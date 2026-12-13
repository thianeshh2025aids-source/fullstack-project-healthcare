import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import {
  attachAuthUser,
  clearSessionCookie,
  requireAuth,
  requireRoles,
  setSessionCookie,
  signSessionToken,
  type AuthenticatedRequest,
} from './server/auth.ts';
import {
  createId,
  getDb,
  hashPassword,
  mutateDb,
  roleLabel,
  sanitizeUser,
  verifyPassword,
} from './server/db.ts';
import {
  runAILabInterpretation,
  runAIMedicationCheck,
  runAIPatientBrief,
  runAISoapDraft,
  runAITriageAssessment,
} from './server/ai.ts';
import type {
  Appointment,
  AppointmentStatus,
  ClinicalNote,
  DashboardSummary,
  LabOrder,
  LabStatus,
  Patient,
  Prescription,
  PrescriptionStatus,
  TriageEntry,
  TriageStatus,
  UserRole,
  VitalsRecord,
} from './src/types/healthcare.ts';

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));
  app.use(attachAuthUser);

  // Health endpoint
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, service: 'ClarityCare HMS', timestamp: new Date().toISOString() });
  });

  // Public staff directory preview for demo role sign-in cards (no passwords/emails leaked unless logged in)
  app.get('/api/auth/demo-accounts', (_req: Request, res: Response) => {
    const db = getDb();
    const accounts = db.users.map((u) => ({
      id: u.id,
      name: u.name,
      role: u.role,
      title: u.title,
      department: u.department,
      avatarUrl: u.avatarUrl,
    }));
    res.json({ accounts });
  });

  app.post('/api/auth/demo-login', (req: Request, res: Response) => {
    const { userId } = req.body as { userId?: string };
    if (!userId) {
      res.status(400).json({ error: 'userId is required.' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.id === userId);
    if (!user) {
      res.status(404).json({ error: 'Staff profile not found.' });
      return;
    }
    const safeUser = sanitizeUser(user);
    const token = signSessionToken(safeUser);
    setSessionCookie(req, res, token);
    res.json({ user: safeUser, token });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const { email, password } = req.body as { email?: string; password?: string };
    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.email.toLowerCase() === email.trim().toLowerCase());
    if (!user || !verifyPassword(password, user.passwordHash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }
    const safeUser = sanitizeUser(user);
    const token = signSessionToken(safeUser);
    setSessionCookie(req, res, token);
    res.json({ user: safeUser, token });
  });

  app.post('/api/auth/register', async (req: Request, res: Response) => {
    const { name, email, password, role, department } = req.body as {
      name?: string;
      email?: string;
      password?: string;
      role?: UserRole;
      department?: string;
    };
    if (!name?.trim() || !email?.trim() || !password || password.length < 6) {
      res.status(400).json({ error: 'Name, valid email, and password (min 6 chars) are required.' });
      return;
    }
    const allowedRoles: UserRole[] = ['physician', 'nurse', 'receptionist'];
    const assignedRole: UserRole = role && allowedRoles.includes(role) ? role : 'nurse';
    const normalizedEmail = email.trim().toLowerCase();

    const existing = getDb().users.find((u) => u.email.toLowerCase() === normalizedEmail);
    if (existing) {
      res.status(409).json({ error: 'An account with that email already exists.' });
      return;
    }

    const created = await mutateDb((db) => {
      const newUser = {
        id: createId('usr'),
        name: name.trim(),
        email: normalizedEmail,
        role: assignedRole,
        title: roleLabel(assignedRole),
        department: department?.trim() || 'General Medicine',
        avatarUrl: '',
        passwordHash: hashPassword(password),
      };
      db.users.push(newUser);
      return sanitizeUser(newUser);
    });

    const token = signSessionToken(created);
    setSessionCookie(req, res, token);
    res.status(201).json({ user: created, token });
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', (req: AuthenticatedRequest, res: Response) => {
    if (!req.staffUser) {
      res.status(401).json({ error: 'Not authenticated.' });
      return;
    }
    res.json({ user: req.staffUser });
  });

  // Dashboard Summary
  app.get('/api/dashboard/summary', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const todayPrefix = '2026-12-12';
    const todaysAppointments = db.appointments.filter((a) =>
      a.dateTime.startsWith(todayPrefix) && a.status !== 'Cancelled'
    ).length;
    const pendingTriageEntries = db.triage.filter((t) => t.status !== 'Discharged');
    const criticalTriage = pendingTriageEntries.filter((t) => t.esiLevel <= 2).length;
    const abnormalLabs = db.labs.filter((l) => l.status === 'Resulted' && l.flaggedAbnormal).length;
    const activePrescriptions = db.prescriptions.filter((p) => p.status === 'Active').length;

    const deptCounts = new Map<string, number>();
    for (const p of db.patients) {
      if (p.status !== 'Discharged') {
        deptCounts.set(p.department, (deptCounts.get(p.department) ?? 0) + 1);
      }
    }
    for (const a of db.appointments) {
      if (a.status === 'Checked In' || a.status === 'In Progress') {
        deptCounts.set(a.department, (deptCounts.get(a.department) ?? 0) + 1);
      }
    }

    const baseDepts = [
      { department: 'Cardiology', capacity: 12 },
      { department: 'Pulmonology', capacity: 10 },
      { department: 'Internal Medicine', capacity: 16 },
      { department: 'Endocrinology', capacity: 8 },
      { department: 'Neurology', capacity: 8 },
    ];

    const departmentLoad = baseDepts.map((d) => ({
      department: d.department,
      activeCases: deptCounts.get(d.department) ?? 1,
      capacity: d.capacity,
    }));

    const weeklyVolume = [
      { day: 'Mon', outpatient: 34, urgent: 9 },
      { day: 'Tue', outpatient: 41, urgent: 12 },
      { day: 'Wed', outpatient: 38, urgent: 8 },
      { day: 'Thu', outpatient: 45, urgent: 14 },
      { day: 'Fri', outpatient: 42, urgent: 11 },
      { day: 'Sat', outpatient: 24, urgent: 15 },
      { day: 'Sun', outpatient: 19 + todaysAppointments, urgent: 7 + pendingTriageEntries.length },
    ];

    const summary: DashboardSummary = {
      metrics: {
        totalPatients: db.patients.length,
        admittedPatients: db.patients.filter((p) => p.status === 'Admitted').length,
        todaysAppointments,
        pendingTriage: pendingTriageEntries.length,
        criticalTriage,
        abnormalLabs,
        activePrescriptions,
      },
      departmentLoad,
      weeklyVolume,
      recentTriage: [...db.triage]
        .sort((a, b) => a.esiLevel - b.esiLevel)
        .slice(0, 5),
      upcomingAppointments: [...db.appointments]
        .filter((a) => a.status !== 'Completed' && a.status !== 'Cancelled')
        .sort((a, b) => a.dateTime.localeCompare(b.dateTime))
        .slice(0, 5),
    };

    res.json(summary);
  });

  // Patients CRUD + Vitals
  app.get('/api/patients', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const q = String(req.query.q ?? '').trim().toLowerCase();
    const risk = String(req.query.risk ?? '').trim();
    const db = getDb();
    let list = [...db.patients];
    if (q) {
      list = list.filter(
        (p) =>
          p.fullName.toLowerCase().includes(q) ||
          p.mrn.toLowerCase().includes(q) ||
          p.department.toLowerCase().includes(q) ||
          p.chronicConditions.some((c) => c.toLowerCase().includes(q))
      );
    }
    if (risk && risk !== 'All') {
      list = list.filter((p) => p.riskLevel === risk);
    }
    res.json({ patients: list });
  });

  app.get('/api/patients/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const patient = db.patients.find((p) => p.id === req.params.id);
    if (!patient) {
      res.status(404).json({ error: 'Patient record not found.' });
      return;
    }
    res.json({
      patient,
      appointments: db.appointments.filter((a) => a.patientId === patient.id),
      notes: db.notes.filter((n) => n.patientId === patient.id),
      prescriptions: db.prescriptions.filter((r) => r.patientId === patient.id),
      labs: db.labs.filter((l) => l.patientId === patient.id),
      triage: db.triage.filter((t) => t.patientId === patient.id),
    });
  });

  app.post('/api/patients', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const body = req.body as Partial<Patient>;
    if (!body.fullName?.trim() || !body.dob?.trim()) {
      res.status(400).json({ error: 'Patient full name and date of birth are required.' });
      return;
    }
    const created = await mutateDb((db) => {
      const num = 40950 + db.patients.length + 1;
      const newPatient: Patient = {
        id: createId('pat'),
        mrn: `MRN-${num}`,
        fullName: body.fullName!.trim(),
        dob: body.dob!.trim(),
        gender: body.gender || 'Female',
        bloodGroup: body.bloodGroup || 'O+',
        phone: body.phone?.trim() || '(415) 555-0100',
        email: body.email?.trim() || '',
        emergencyContact: body.emergencyContact?.trim() || 'On file',
        insuranceProvider: body.insuranceProvider?.trim() || 'Self-Pay / Pending',
        primaryPhysician: body.primaryPhysician?.trim() || 'Dr. Elena Vance',
        department: body.department?.trim() || 'Internal Medicine',
        allergies: Array.isArray(body.allergies) ? body.allergies : [],
        chronicConditions: Array.isArray(body.chronicConditions) ? body.chronicConditions : [],
        riskLevel: body.riskLevel || 'Low',
        status: body.status || 'Active',
        lastVisit: new Date().toISOString().slice(0, 10),
        vitalsHistory: Array.isArray(body.vitalsHistory) ? body.vitalsHistory : [],
      };
      db.patients.unshift(newPatient);
      return newPatient;
    });
    res.status(201).json({ patient: created });
  });

  app.patch('/api/patients/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const patch = req.body as Partial<Patient>;
    const updated = await mutateDb((db) => {
      const idx = db.patients.findIndex((p) => p.id === req.params.id);
      if (idx === -1) return null;
      const current = db.patients[idx];
      db.patients[idx] = {
        ...current,
        status: patch.status ?? current.status,
        riskLevel: patch.riskLevel ?? current.riskLevel,
        department: patch.department ?? current.department,
        primaryPhysician: patch.primaryPhysician ?? current.primaryPhysician,
        allergies: Array.isArray(patch.allergies) ? patch.allergies : current.allergies,
        chronicConditions: Array.isArray(patch.chronicConditions)
          ? patch.chronicConditions
          : current.chronicConditions,
      };
      return db.patients[idx];
    });
    if (!updated) {
      res.status(404).json({ error: 'Patient not found.' });
      return;
    }
    res.json({ patient: updated });
  });

  app.post(
    '/api/patients/:id/vitals',
    requireRoles('admin', 'physician', 'nurse'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { heartRate, bpSystolic, bpDiastolic, spo2, temperatureC, respiratoryRate } = req.body as Partial<VitalsRecord>;
      if (
        typeof heartRate !== 'number' ||
        typeof bpSystolic !== 'number' ||
        typeof bpDiastolic !== 'number' ||
        typeof spo2 !== 'number'
      ) {
        res.status(400).json({ error: 'Valid numeric vitals (HR, BP, SpO2) are required.' });
        return;
      }

      const result = await mutateDb((db) => {
        const patient = db.patients.find((p) => p.id === req.params.id);
        if (!patient) return null;
        const record: VitalsRecord = {
          id: createId('vit'),
          recordedAt: new Date().toISOString(),
          recordedBy: req.staffUser!.name,
          heartRate,
          bpSystolic,
          bpDiastolic,
          spo2,
          temperatureC: typeof temperatureC === 'number' ? temperatureC : 36.7,
          respiratoryRate: typeof respiratoryRate === 'number' ? respiratoryRate : 16,
        };
        patient.vitalsHistory.push(record);
        patient.lastVisit = new Date().toISOString().slice(0, 10);
        return { patient, record };
      });

      if (!result) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      res.status(201).json(result);
    }
  );

  // Appointments
  app.get('/api/appointments', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const status = String(req.query.status ?? 'All');
    const db = getDb();
    let items = [...db.appointments].sort((a, b) => a.dateTime.localeCompare(b.dateTime));
    if (status !== 'All') {
      items = items.filter((a) => a.status === status);
    }
    res.json({ appointments: items });
  });

  app.post('/api/appointments', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const { patientId, physicianName, department, dateTime, durationMin, type, chiefComplaint, notes } =
      req.body as Partial<Appointment>;
    if (!patientId || !dateTime || !chiefComplaint?.trim()) {
      res.status(400).json({ error: 'Patient, date/time, and chief complaint are required.' });
      return;
    }

    const created = await mutateDb((db) => {
      const patient = db.patients.find((p) => p.id === patientId);
      if (!patient) return null;
      const item: Appointment = {
        id: createId('apt'),
        patientId: patient.id,
        patientName: patient.fullName,
        patientMrn: patient.mrn,
        physicianName: physicianName?.trim() || patient.primaryPhysician,
        department: department?.trim() || patient.department,
        dateTime,
        durationMin: Number(durationMin) || 30,
        type: type || 'Consultation',
        status: 'Scheduled',
        chiefComplaint: chiefComplaint.trim(),
        notes: notes?.trim() || '',
      };
      db.appointments.unshift(item);
      return item;
    });

    if (!created) {
      res.status(404).json({ error: 'Selected patient not found.' });
      return;
    }
    res.status(201).json({ appointment: created });
  });

  app.patch('/api/appointments/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const { status, notes } = req.body as { status?: AppointmentStatus; notes?: string };
    const updated = await mutateDb((db) => {
      const apt = db.appointments.find((a) => a.id === req.params.id);
      if (!apt) return null;
      if (status) apt.status = status;
      if (typeof notes === 'string') apt.notes = notes;
      return apt;
    });
    if (!updated) {
      res.status(404).json({ error: 'Appointment not found.' });
      return;
    }
    res.json({ appointment: updated });
  });

  // Clinical Notes (SOAP)
  app.get('/api/notes', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const patientId = req.query.patientId ? String(req.query.patientId) : null;
    const db = getDb();
    let notes = [...db.notes].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    if (patientId) {
      notes = notes.filter((n) => n.patientId === patientId);
    }
    res.json({ notes });
  });

  app.post(
    '/api/notes',
    requireRoles('admin', 'physician', 'nurse'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { patientId, encounterType, subjective, objective, assessment, plan, icdCodes, dischargeSummary } =
        req.body as Partial<ClinicalNote>;
      if (!patientId || !subjective?.trim() || !assessment?.trim() || !plan?.trim()) {
        res.status(400).json({ error: 'Patient, subjective, assessment, and plan sections are required.' });
        return;
      }

      const created = await mutateDb((db) => {
        const patient = db.patients.find((p) => p.id === patientId);
        if (!patient) return null;
        const note: ClinicalNote = {
          id: createId('note'),
          patientId: patient.id,
          patientName: patient.fullName,
          authorName: req.staffUser!.name,
          authorRole: req.staffUser!.title,
          createdAt: new Date().toISOString(),
          encounterType: encounterType?.trim() || 'Clinical Encounter',
          subjective: subjective.trim(),
          objective: objective?.trim() || '',
          assessment: assessment.trim(),
          plan: plan.trim(),
          icdCodes: Array.isArray(icdCodes) ? icdCodes : [],
          dischargeSummary: dischargeSummary?.trim(),
        };
        db.notes.unshift(note);
        return note;
      });

      if (!created) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      res.status(201).json({ note: created });
    }
  );

  // Prescriptions
  app.get('/api/prescriptions', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const patientId = req.query.patientId ? String(req.query.patientId) : null;
    const db = getDb();
    let list = [...db.prescriptions].sort((a, b) => b.prescribedAt.localeCompare(a.prescribedAt));
    if (patientId) {
      list = list.filter((p) => p.patientId === patientId);
    }
    res.json({ prescriptions: list });
  });

  app.post(
    '/api/prescriptions',
    requireRoles('admin', 'physician'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { patientId, medication, dosage, frequency, duration, interactionSummary, warnings } =
        req.body as Partial<Prescription>;
      if (!patientId || !medication?.trim() || !dosage?.trim() || !frequency?.trim()) {
        res.status(400).json({ error: 'Patient, medication, dosage, and frequency are required.' });
        return;
      }

      const created = await mutateDb((db) => {
        const patient = db.patients.find((p) => p.id === patientId);
        if (!patient) return null;
        const rx: Prescription = {
          id: createId('rx'),
          patientId: patient.id,
          patientName: patient.fullName,
          medication: medication.trim(),
          dosage: dosage.trim(),
          frequency: frequency.trim(),
          duration: duration?.trim() || '30 days',
          prescribedBy: req.staffUser!.name,
          prescribedAt: new Date().toISOString(),
          status: 'Active',
          interactionSummary: interactionSummary?.trim() || 'Clinician reviewed.',
          warnings: Array.isArray(warnings) ? warnings : [],
        };
        db.prescriptions.unshift(rx);
        return rx;
      });

      if (!created) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      res.status(201).json({ prescription: created });
    }
  );

  app.patch(
    '/api/prescriptions/:id',
    requireRoles('admin', 'physician'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { status } = req.body as { status?: PrescriptionStatus };
      if (!status) {
        res.status(400).json({ error: 'Status is required.' });
        return;
      }
      const updated = await mutateDb((db) => {
        const rx = db.prescriptions.find((r) => r.id === req.params.id);
        if (!rx) return null;
        rx.status = status;
        return rx;
      });
      if (!updated) {
        res.status(404).json({ error: 'Prescription not found.' });
        return;
      }
      res.json({ prescription: updated });
    }
  );

  // Labs
  app.get('/api/labs', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const patientId = req.query.patientId ? String(req.query.patientId) : null;
    const db = getDb();
    let list = [...db.labs].sort((a, b) => b.orderedAt.localeCompare(a.orderedAt));
    if (patientId) {
      list = list.filter((l) => l.patientId === patientId);
    }
    res.json({ labs: list });
  });

  app.post(
    '/api/labs',
    requireRoles('admin', 'physician', 'nurse'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { patientId, testName, category, referenceRange } = req.body as Partial<LabOrder>;
      if (!patientId || !testName?.trim()) {
        res.status(400).json({ error: 'Patient and test name are required.' });
        return;
      }

      const created = await mutateDb((db) => {
        const patient = db.patients.find((p) => p.id === patientId);
        if (!patient) return null;
        const lab: LabOrder = {
          id: createId('lab'),
          patientId: patient.id,
          patientName: patient.fullName,
          testName: testName.trim(),
          category: category || 'Metabolic',
          orderedBy: req.staffUser!.name,
          orderedAt: new Date().toISOString(),
          status: 'Pending',
          resultValue: 'Awaiting specimen',
          referenceRange: referenceRange?.trim() || 'Standard clinical range',
          flaggedAbnormal: false,
          aiInterpretation: '',
        };
        db.labs.unshift(lab);
        return lab;
      });

      if (!created) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      res.status(201).json({ lab: created });
    }
  );

  app.patch(
    '/api/labs/:id',
    requireRoles('admin', 'physician', 'nurse'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { status, resultValue, flaggedAbnormal, aiInterpretation } = req.body as {
        status?: LabStatus;
        resultValue?: string;
        flaggedAbnormal?: boolean;
        aiInterpretation?: string;
      };
      const updated = await mutateDb((db) => {
        const lab = db.labs.find((l) => l.id === req.params.id);
        if (!lab) return null;
        if (status) lab.status = status;
        if (typeof resultValue === 'string') lab.resultValue = resultValue;
        if (typeof flaggedAbnormal === 'boolean') lab.flaggedAbnormal = flaggedAbnormal;
        if (typeof aiInterpretation === 'string') lab.aiInterpretation = aiInterpretation;
        return lab;
      });
      if (!updated) {
        res.status(404).json({ error: 'Lab order not found.' });
        return;
      }
      res.json({ lab: updated });
    }
  );

  // Triage Queue
  app.get('/api/triage', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    const db = getDb();
    const list = [...db.triage].sort((a, b) => {
      if (a.status === 'Discharged' && b.status !== 'Discharged') return 1;
      if (a.status !== 'Discharged' && b.status === 'Discharged') return -1;
      return a.esiLevel - b.esiLevel;
    });
    res.json({ triage: list });
  });

  app.post(
    '/api/triage',
    requireRoles('admin', 'physician', 'nurse'),
    async (req: AuthenticatedRequest, res: Response) => {
      const body = req.body as Omit<TriageEntry, 'id' | 'patientName' | 'patientMrn' | 'createdAt' | 'assessedBy'>;
      if (!body.patientId || !body.symptoms?.trim() || !body.vitals) {
        res.status(400).json({ error: 'Patient, symptoms, and vitals are required.' });
        return;
      }

      const created = await mutateDb((db) => {
        const patient = db.patients.find((p) => p.id === body.patientId);
        if (!patient) return null;

        const vitalsEntry: VitalsRecord = {
          id: createId('vit'),
          recordedAt: new Date().toISOString(),
          recordedBy: req.staffUser!.name,
          ...body.vitals,
        };
        patient.vitalsHistory.push(vitalsEntry);
        patient.lastVisit = new Date().toISOString().slice(0, 10);
        if (body.esiLevel <= 2) {
          patient.riskLevel = 'Critical';
        } else if (body.esiLevel === 3 && patient.riskLevel === 'Low') {
          patient.riskLevel = 'Moderate';
        }

        const entry: TriageEntry = {
          id: createId('tri'),
          patientId: patient.id,
          patientName: patient.fullName,
          patientMrn: patient.mrn,
          symptoms: body.symptoms.trim(),
          vitals: body.vitals,
          esiLevel: body.esiLevel || 3,
          urgencyLabel: body.urgencyLabel || 'Urgent',
          recommendedDepartment: body.recommendedDepartment || patient.department,
          aiTriageSummary: body.aiTriageSummary || '',
          redFlags: Array.isArray(body.redFlags) ? body.redFlags : [],
          immediateActions: Array.isArray(body.immediateActions) ? body.immediateActions : [],
          differentialConsiderations: Array.isArray(body.differentialConsiderations)
            ? body.differentialConsiderations
            : [],
          status: 'Waiting',
          createdAt: new Date().toISOString(),
          assessedBy: req.staffUser!.name,
        };
        db.triage.unshift(entry);
        return entry;
      });

      if (!created) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      res.status(201).json({ triage: created });
    }
  );

  app.patch(
    '/api/triage/:id',
    requireRoles('admin', 'physician', 'nurse'),
    async (req: AuthenticatedRequest, res: Response) => {
      const { status } = req.body as { status?: TriageStatus };
      if (!status) {
        res.status(400).json({ error: 'Status is required.' });
        return;
      }
      const updated = await mutateDb((db) => {
        const entry = db.triage.find((t) => t.id === req.params.id);
        if (!entry) return null;
        entry.status = status;
        return entry;
      });
      if (!updated) {
        res.status(404).json({ error: 'Triage entry not found.' });
        return;
      }
      res.json({ triage: updated });
    }
  );

  // Server-Side Gemini AI Clinical Decision Support Endpoints
  app.post('/api/ai/triage', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { patientId, symptoms, vitals } = req.body as {
        patientId?: string;
        symptoms?: string;
        vitals?: {
          heartRate: number;
          bpSystolic: number;
          bpDiastolic: number;
          spo2: number;
          temperatureC: number;
          respiratoryRate: number;
        };
      };
      if (!patientId || !symptoms?.trim() || !vitals) {
        res.status(400).json({ error: 'Patient, symptoms, and vitals are required for AI triage.' });
        return;
      }
      const patient = getDb().patients.find((p) => p.id === patientId);
      if (!patient) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      const assessment = await runAITriageAssessment({ patient, symptoms: symptoms.trim(), vitals });
      res.json({ assessment });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI triage analysis failed.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/ai/soap-draft', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { patientId, shorthand, encounterType } = req.body as {
        patientId?: string;
        shorthand?: string;
        encounterType?: string;
      };
      if (!patientId || !shorthand?.trim()) {
        res.status(400).json({ error: 'Patient and clinical shorthand are required.' });
        return;
      }
      const patient = getDb().patients.find((p) => p.id === patientId);
      if (!patient) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      const draft = await runAISoapDraft({
        patient,
        shorthand: shorthand.trim(),
        encounterType: encounterType?.trim() || 'Outpatient Consultation',
      });
      res.json({ draft });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI SOAP note generation failed.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/ai/medication-check', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { patientId, medication, dosage, frequency } = req.body as {
        patientId?: string;
        medication?: string;
        dosage?: string;
        frequency?: string;
      };
      if (!patientId || !medication?.trim()) {
        res.status(400).json({ error: 'Patient and medication name are required.' });
        return;
      }
      const db = getDb();
      const patient = db.patients.find((p) => p.id === patientId);
      if (!patient) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      const activePrescriptions = db.prescriptions.filter(
        (r) => r.patientId === patient.id && r.status === 'Active'
      );
      const check = await runAIMedicationCheck({
        patient,
        activePrescriptions,
        proposedMedication: medication.trim(),
        proposedDosage: dosage?.trim() || 'Standard dose',
        proposedFrequency: frequency?.trim() || 'Daily',
      });
      res.json({ check });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Medication interaction screening failed.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/ai/lab-interpret', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { labId } = req.body as { labId?: string };
      if (!labId) {
        res.status(400).json({ error: 'labId is required.' });
        return;
      }
      const db = getDb();
      const lab = db.labs.find((l) => l.id === labId);
      if (!lab) {
        res.status(404).json({ error: 'Lab order not found.' });
        return;
      }
      const patient = db.patients.find((p) => p.id === lab.patientId);
      if (!patient) {
        res.status(404).json({ error: 'Associated patient not found.' });
        return;
      }
      const interpretation = await runAILabInterpretation({ patient, lab });
      await mutateDb((store) => {
        const target = store.labs.find((l) => l.id === lab.id);
        if (target) {
          target.aiInterpretation = `${interpretation.clinicalSignificance}: ${interpretation.summary}`;
          if (interpretation.clinicalSignificance === 'Abnormal' || interpretation.clinicalSignificance === 'Critical') {
            target.flaggedAbnormal = true;
          }
        }
      });
      res.json({ interpretation });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Lab interpretation failed.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/ai/patient-brief', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { patientId } = req.body as { patientId?: string };
      if (!patientId) {
        res.status(400).json({ error: 'patientId is required.' });
        return;
      }
      const db = getDb();
      const patient = db.patients.find((p) => p.id === patientId);
      if (!patient) {
        res.status(404).json({ error: 'Patient not found.' });
        return;
      }
      const brief = await runAIPatientBrief({
        patient,
        notes: db.notes.filter((n) => n.patientId === patient.id),
        prescriptions: db.prescriptions.filter((r) => r.patientId === patient.id),
        labs: db.labs.filter((l) => l.patientId === patient.id),
      });
      res.json({ brief });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Clinical brief generation failed.';
      res.status(500).json({ error: message });
    }
  });

  // Vite middleware in development, static files in production
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ClarityCare HMS server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ClarityCare HMS server:', err);
  process.exit(1);
});

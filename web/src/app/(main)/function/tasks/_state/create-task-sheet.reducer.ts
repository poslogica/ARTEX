import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type {
  AssetInterceptRuleInput,
  Company,
  CoverageProfile,
  LLMProfile,
  TaskCredentialInput,
  TaskMode,
  TaskWizardResult,
} from "@/lib/types";

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
const UPLOAD_MARKER = "[Uploaded Files (Absolute Paths)]";

// appendUploads folds newly-uploaded files' ABSOLUTE paths into the description as a
// Read/Bash-friendly manifest — the worker opens them by path. Keeps one marked block:
// first upload adds the header, later uploads append bullets under it. Each file comes
// in as an already-rendered "- <path> (<size>)" line, so this file needs no formatter.
export function appendUploads(desc: string, lines: string[]): string {
  const bullets = lines.join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} worker can open them by path with Read/Bash:\n${bullets}\n`;
}

export type CreateTaskForm = {
  name: string;
  categoryID: number | undefined;
  description: string;
  goal: string;
  selectedTemplateID: number | null;
  sourceTaskIDs: string[];
  companyIDs: number[];
  llmProfileIDs: string[];
  llmRotate: boolean;
  /** Task-level timeout (minutes); empty/0 = no limit. */
  timeoutMin: string;
  /** Planner heartbeat (minutes); default 10, minimum 10 (matching the backend). */
  heartbeatMin: string;
  /** Dispatch a seed intent at creation so the worker starts without waiting for the first planner round; off by default, standard plan-then-execute. */
  seedFirstIntent: boolean;
  /** Asset coverage feature; on by default. Off = no coverage computed/displayed, no scope accumulation, scope-related tools hidden (company links unaffected). */
  coverageEnabled: boolean;
  /** Execution mode: "goal" (default) stops once goals are proven; "coverage" exhausts the surface x risk frontier. */
  taskMode: TaskMode;
  /** Curated risk-class profile used when taskMode is "coverage". */
  coverageProfile: CoverageProfile;
  /** Task-level asset intercept rules (this task only, never entering the global table). */
  interceptRules: AssetInterceptRuleInput[];
  /**
   * Target gate: the switch that decides whether the block rules above are matched against outbound network
   * targets at all. "auto" sends nothing, so the backend keeps its default (on for scoped tasks, off otherwise).
   */
  targetGateMode: "auto" | "on" | "off";
  /** Turbo mode: approvals of this task are accepted automatically; off by default, and only sent when on. */
  turbo: boolean;
  /** Test accounts declared at creation (#3); an empty password = the agent registers that account and records it. */
  credentials: TaskCredentialInput[];
};

export type CreateTaskOptions = {
  profiles: LLMProfile[];
  companies: Company[];
};

/** File upload (method 1): files are staged under drafts/<draftId>/uploads/ before the task is created. */
export type CreateTaskUpload = {
  count: number;
};

export type CreateTaskRequest = "upload" | "create" | "wizard";

/** CreateTaskMode picks how the drawer was opened: the plain form, or the AI-assisted one. */
export type CreateTaskMode = "plain" | "assisted";

export type CreateTaskSheetState = {
  open: boolean;
  mode: CreateTaskMode;
  form: CreateTaskForm;
  options: CreateTaskOptions;
  upload: CreateTaskUpload;
  /** intent is the assisted mode's plain-language brief; it never becomes a form field. */
  intent: string;
  /** wizard is the last answer of POST /tasks/wizard (checks, or a draft that was applied). */
  wizard: TaskWizardResult | null;
  requests: Requests<CreateTaskRequest>;
};

export type CreateTaskTemplate = Pick<CreateTaskForm, "description" | "goal" | "categoryID" | "interceptRules">;

export type CreateTaskSheetAction =
  | RequestAction<CreateTaskRequest>
  | { type: "openChanged"; open: boolean }
  | { type: "openRequested"; assisted: boolean }
  | { type: "intentChanged"; intent: string }
  | { type: "wizardLoaded"; wizard: TaskWizardResult }
  | { type: "formFieldChanged"; patch: Partial<CreateTaskForm> }
  | { type: "templateApplied"; template: CreateTaskTemplate }
  | { type: "credentialAdded" }
  | { type: "credentialChanged"; index: number; patch: Partial<TaskCredentialInput> }
  | { type: "credentialRemoved"; index: number }
  | { type: "profilesLoaded"; profiles: LLMProfile[] }
  | { type: "companiesLoaded"; companies: Company[] }
  | { type: "filesUploaded"; manifestLines: string[] }
  | { type: "taskCreated" };

export const initialCreateTaskForm: CreateTaskForm = {
  name: "",
  categoryID: undefined,
  description: "",
  goal: "",
  selectedTemplateID: null,
  sourceTaskIDs: [],
  companyIDs: [],
  llmProfileIDs: [],
  llmRotate: false,
  timeoutMin: "",
  heartbeatMin: "10",
  seedFirstIntent: false,
  coverageEnabled: true,
  taskMode: "goal",
  coverageProfile: "web_api",
  interceptRules: [],
  targetGateMode: "auto",
  turbo: true,
  credentials: [],
};

export const initialCreateTaskSheetState: CreateTaskSheetState = {
  open: false,
  mode: "plain",
  form: initialCreateTaskForm,
  options: { profiles: [], companies: [] },
  upload: { count: 0 },
  intent: "",
  wizard: null,
  requests: createRequests(["upload", "create", "wizard"]),
};

function withForm(state: CreateTaskSheetState, patch: Partial<CreateTaskForm>): CreateTaskSheetState {
  return { ...state, form: { ...state.form, ...patch } };
}

export function createTaskSheetReducer(
  state: CreateTaskSheetState,
  action: CreateTaskSheetAction,
): CreateTaskSheetState {
  if (isRequestAction<CreateTaskRequest>(action))
    return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      // Closing discards the wizard answer (the applied text stays in the form); the
      // intent survives, so reopening assisted mode still shows what was written.
      return action.open ? { ...state, open: true } : { ...state, open: false, wizard: null };
    case "openRequested":
      return { ...state, open: true, mode: action.assisted ? "assisted" : "plain", wizard: null };
    case "intentChanged":
      return { ...state, intent: action.intent };
    case "wizardLoaded":
      return { ...state, wizard: action.wizard };
    case "formFieldChanged": {
      const next = { ...state.form, ...action.patch };
      if (action.patch.taskMode === "coverage") {
        next.coverageEnabled = true;
      } else if (action.patch.coverageEnabled === false) {
        next.taskMode = "goal";
      }
      // The wizard's verdict describes the text it was given: once the goal or the
      // description is edited, its check, scope and decomposition are stale, so the
      // report goes with them and the operator re-checks instead of reading a stale pass.
      const textChanged = action.patch.goal !== undefined || action.patch.description !== undefined;
      return { ...state, form: next, wizard: textChanged ? null : state.wizard };
    }
    case "templateApplied":
      // A template replaces the description, so the uploaded-files note no longer applies.
      return { ...withForm(state, action.template), upload: { ...state.upload, count: 0 }, wizard: null };
    case "credentialAdded":
      return withForm(state, {
        credentials: [...state.form.credentials, { domain: "", username: "", password: "", note: "" }],
      });
    case "credentialChanged":
      return withForm(state, {
        credentials: state.form.credentials.map((credential, i) =>
          i === action.index ? { ...credential, ...action.patch } : credential,
        ),
      });
    case "credentialRemoved":
      return withForm(state, { credentials: state.form.credentials.filter((_, i) => i !== action.index) });
    case "profilesLoaded":
      return { ...state, options: { ...state.options, profiles: action.profiles } };
    case "companiesLoaded":
      return { ...state, options: { ...state.options, companies: action.companies } };
    case "filesUploaded":
      return {
        ...withForm(state, { description: appendUploads(state.form.description, action.manifestLines) }),
        upload: { ...state.upload, count: state.upload.count + action.manifestLines.length },
      };
    case "taskCreated":
      return {
        ...state,
        open: false,
        mode: "plain",
        form: initialCreateTaskForm,
        upload: { ...state.upload, count: 0 },
        intent: "",
        wizard: null,
      };
  }
}

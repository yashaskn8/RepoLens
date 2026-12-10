/**
 * Centralized typed API client for RepoLens backend communication.
 * Includes credentials by default and automatically attaches X-CSRF-Token on state-modifying requests.
 */

import { buildApiRequestUrl } from '@/lib/apiRequestUrl';

import {
  ChangeAnalysisPRRequest,
  ChangeAnalysisReportResponse,
  ChangeAnalysisRequest,
  ChangeAnalysisResponse,
  ChangeAnalysisSummary,
  ChangeAnalysisTelemetry,
  ChangeImpact,
  ChangeReviewReport,
  DeliveryPreviewResponse,
  DeliveryRequest,
  DeliveryResponse,
  FixPlan,
  Finding,
  HealthResponse,
  JobResource,
  JobCollection,
  PatchRejectRequest,
  PatchResponse,
  PatchReviewRequest,
  PatchReviseRequest,
  PatchWorkflowResult,
  ResearchResult,
  RemediationAccepted,
  ReviewPublicationPreviewResponse,
  ReviewPublicationPublishResponse,
  Scan,
  ScanCreate,
  ScanReportResource,
  ScanTelemetry,
  StructuralDiffResult,
  UserLoginRequest,
  UserRegisterRequest,
  UserResponse,
} from '@/types/domain';

export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, '');
  if (process.env.NODE_ENV === 'production') {
    if (!configured) {
      throw new Error('RepoLens production requires NEXT_PUBLIC_API_BASE_URL.');
    }
    let apiOrigin: URL;
    try {
      apiOrigin = new URL(configured);
    } catch {
      throw new Error('RepoLens production requires an absolute NEXT_PUBLIC_API_BASE_URL origin.');
    }
    const apiHost = apiOrigin.hostname.toLowerCase();
    const isIpLiteral = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(apiHost) || apiHost.startsWith('[');
    const isDevelopmentHost =
      apiHost === 'localhost' || apiHost.endsWith('.localhost') || apiHost === 'testserver';
    if (
      apiOrigin.protocol !== 'https:' ||
      apiOrigin.username ||
      apiOrigin.password ||
      apiOrigin.search ||
      apiOrigin.hash ||
      (apiOrigin.pathname !== '/' && apiOrigin.pathname !== '') ||
      isIpLiteral ||
      isDevelopmentHost
    ) {
      throw new Error('RepoLens production API base must be a credential-free HTTPS origin.');
    }
    return apiOrigin.origin;
  }
  if (configured) {
    if (typeof window !== 'undefined') {
      // Host-only cookies are not shared between localhost and 127.0.0.1.
      // Align explicitly configured loopback API URLs with the browser's
      // loopback hostname; leave remote development API origins unchanged.
      const browserHost = window.location.hostname.toLowerCase();
      if (browserHost === 'localhost' || browserHost === '127.0.0.1') {
        const loopbackOrigin = configured.match(
          /^(https?:\/\/)(localhost|127\.0\.0\.1)(?=[:/]|$)/i,
        );
        if (loopbackOrigin) {
          return `${loopbackOrigin[1]}${browserHost}${configured.slice(loopbackOrigin[0].length)}`;
        }
      }
    }
    return configured;
  }
  if (typeof window !== 'undefined') {
    // Keep localhost/127.0.0.1 consistent with the page host. Cookies are
    // host-scoped, so mixing the two names creates a false logged-in state.
    return `${window.location.protocol}//${window.location.hostname}:8000`;
  }
  return 'http://localhost:8000';
}

type ApiErrorDetail = {
  message?: unknown;
  error_code?: unknown;
  detail?: unknown;
  msg?: unknown;
};

export class ApiError extends Error {
  readonly status: number;
  readonly errorCode?: string;

  constructor(message: string, status: number, errorCode?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errorCode = errorCode;
  }
}

function cleanMessage(value: string): string {
  return value.trim().replace(/^Value error,\s*/i, '');
}

function humanizeErrorCode(value: string): string {
  const text = value.toLowerCase().replace(/_/g, ' ');
  return text ? text[0].toUpperCase() + text.slice(1) : '';
}

function extractApiMessage(value: unknown): string | null {
  if (typeof value === 'string') return cleanMessage(value) || null;
  if (Array.isArray(value)) {
    const messages = value.map(extractApiMessage).filter((item): item is string => Boolean(item));
    return messages.length ? [...new Set(messages)].join('. ') : null;
  }
  if (!value || typeof value !== 'object') return null;
  const detail = value as ApiErrorDetail;
  return (
    extractApiMessage(detail.message) ||
    extractApiMessage(detail.msg) ||
    extractApiMessage(detail.detail) ||
    (typeof detail.error_code === 'string' ? humanizeErrorCode(detail.error_code) : null)
  );
}

function extractErrorCode(value: unknown): string | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const body = value as ApiErrorDetail;
  if (typeof body.error_code === 'string') return body.error_code;
  if (body.detail && typeof body.detail === 'object' && !Array.isArray(body.detail)) {
    const nested = body.detail as ApiErrorDetail;
    return typeof nested.error_code === 'string' ? nested.error_code : undefined;
  }
  return undefined;
}

export async function apiErrorFromResponse(response: Response, fallback: string): Promise<ApiError> {
  let payload: unknown = null;
  try {
    const body = await response.text();
    if (body) {
      try {
        payload = JSON.parse(body);
      } catch {
        if (response.headers.get('content-type')?.toLowerCase().startsWith('text/plain')) {
          payload = body.slice(0, 240);
        }
      }
    }
  } catch {
    // The fallback remains authoritative when an error body cannot be read.
  }
  const message = extractApiMessage(payload) || `${fallback} (${response.status})`;
  return new ApiError(message, response.status, extractErrorCode(payload));
}

export function getErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message.trim()) return error.message;
  if (typeof error === 'string' && error.trim()) return error;
  return fallback;
}

/**
 * Extract CSRF token from client cookie.
 */
export function getCsrfToken(): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(/(?:^|;\s*)repolens_csrf=([^;]*)/);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

/**
 * Standard fetch wrapper attaching credentials and CSRF tokens.
 */
export async function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  const url = buildApiRequestUrl(getApiBaseUrl(), input);
  const method = (init?.method || 'GET').toUpperCase();
  const headers = new Headers(init?.headers || {});

  if (!headers.has('Content-Type') && method !== 'GET' && method !== 'HEAD') {
    headers.set('Content-Type', 'application/json');
  }

  // Attach CSRF token on state-modifying requests
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrfToken = getCsrfToken();
    if (csrfToken && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', csrfToken);
    }
  }

  try {
    return await fetch(url, {
      ...init,
      headers,
      credentials: 'include',
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiError('Unable to reach the RepoLens server. Check that the backend is running.', 0, 'NETWORK_ERROR');
  }
}

/* ========================================================================= */
/* Authentication API                                                        */
/* ========================================================================= */

export async function registerUser(payload: UserRegisterRequest): Promise<UserResponse> {
  const response = await apiFetch('/api/v1/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Registration failed');
  }

  return response.json();
}

export async function loginUser(payload: UserLoginRequest): Promise<UserResponse> {
  const response = await apiFetch('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Login failed');
  }

  return response.json();
}

export async function logoutUser(): Promise<{ message: string }> {
  const response = await apiFetch('/api/v1/auth/logout', {
    method: 'POST',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Logout failed');
  }

  return response.json();
}

export async function fetchCurrentUser(): Promise<UserResponse> {
  const response = await apiFetch('/api/v1/auth/me', {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Authentication required');
  }

  return response.json();
}

/* ========================================================================= */
/* System & Health API                                                       */
/* ========================================================================= */

/** Read-only aggregate operations status; the server independently requires an operator. */
export async function fetchOperationsOverview(signal?: AbortSignal): Promise<Record<string, unknown>> {
  const response = await apiFetch('/api/v1/operations/overview', { cache: 'no-store', signal });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Operations overview unavailable');
  const value: unknown = await response.json();
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid operations response.');
  return value as Record<string, unknown>;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const response = await apiFetch('/health', {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Health check failed');
  }

  return response.json();
}

/* ========================================================================= */
/* Scan API                                                                  */
/* ========================================================================= */

export async function startScan(payload: ScanCreate): Promise<Scan> {
  const response = await apiFetch('/api/v1/scans', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Scan initiation failed');
  }

  return response.json();
}

export async function explainChainBrainSignal(scanId: string, signalIndex: number): Promise<Record<string, unknown>> {
  const res = await apiFetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}/supply-chain/signals/${signalIndex}/explain`,
    { method: 'POST' },
  );
  if (!res.ok) throw await apiErrorFromResponse(res, 'AI explanation unavailable');
  return res.json();
}

export async function fetchScan(scanId: string, signal = AbortSignal.timeout(15000)): Promise<Scan> {
  const response = await apiFetch(`/api/v1/scans/${scanId}`, {
    cache: 'no-store', signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch scan status');
  }

  const scan: Scan = await response.json();
  if (!scan || scan.id !== scanId) throw new ApiError('Scan response identity mismatch.', 502, 'SCAN_IDENTITY_MISMATCH');
  return scan;
}

export async function requestScanReport(scanId: string): Promise<ScanReportResource> {
  const response = await apiFetch(`/api/v1/scans/${scanId}/reports`, { method: 'POST' });
  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Report generation request failed');
  }
  return response.json();
}

export async function fetchLatestScanReport(
  scanId: string,
  signal?: AbortSignal
): Promise<ScanReportResource | null> {
  const response = await apiFetch(`/api/v1/scans/${scanId}/reports/latest`, {
    cache: 'no-store',
    signal,
  });
  if (response.status === 404) return null;
  if (!response.ok) throw await apiErrorFromResponse(response, 'Failed to restore report status');
  return response.json();
}

export async function fetchReport(reportId: string, signal?: AbortSignal): Promise<ScanReportResource> {
  const response = await apiFetch(`/api/v1/reports/${reportId}`, { cache: 'no-store', signal });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Failed to fetch report status');
  return response.json();
}

export async function downloadReportPdf(reportId: string): Promise<Blob> {
  const response = await apiFetch(`/api/v1/reports/${reportId}/download`, { cache: 'no-store' });
  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Report download failed');
  }
  const contentType = response.headers.get('content-type')?.toLowerCase() || '';
  if (!contentType.startsWith('application/pdf')) {
    throw new Error('The report server returned an unexpected file type.');
  }
  return response.blob();
}

/** Download verified, open findings as a read-only SARIF 2.1.0 artifact. */
export async function downloadScanSarif(scanId: string): Promise<Blob> {
  const response = await apiFetch(`/api/v1/scans/${encodeURIComponent(scanId)}/report/sarif`, {
    cache: 'no-store',
  });
  if (!response.ok) throw await apiErrorFromResponse(response, 'SARIF export failed');
  const contentType = response.headers.get('content-type')?.toLowerCase() || '';
  if (!contentType.startsWith('application/sarif+json')) {
    throw new Error('The scan server returned an unexpected SARIF file type.');
  }
  return response.blob();
}

/** Download an owned scan's structured report using the normal authenticated API. */
export async function downloadScanDataReport(
  scanId: string,
  format: 'markdown' | 'json',
  signal?: AbortSignal,
): Promise<Blob> {
  const response = await apiFetch(`/api/v1/scans/${encodeURIComponent(scanId)}/report/${format}`, {
    cache: 'no-store', signal,
  });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Scan report download failed');
  const expected = format === 'markdown' ? 'text/markdown' : 'application/json';
  if (!response.headers.get('content-type')?.toLowerCase().startsWith(expected)) {
    throw new Error('The scan server returned an unexpected report file type.');
  }
  return response.blob();
}

export async function fetchScanFindings(scanId: string, signal = AbortSignal.timeout(60000)): Promise<Finding[]> {
  // The server caps a page at 500. A single default request (100 findings)
  // silently discarded later verified results on large scans.
  const pageSize = 500;
  const maxPages = 20;
  const all: Finding[] = [];
  const seen = new Set<string>();

  for (let page = 0; page < maxPages; page += 1) {
    const params = new URLSearchParams({
      limit: String(pageSize),
      offset: String(page * pageSize),
    });
    const response = await apiFetch(`/api/v1/scans/${scanId}/findings?${params}`, {
      cache: 'no-store', signal,
    });
    if (!response.ok) {
      throw await apiErrorFromResponse(response, 'Failed to fetch scan findings');
    }
    const batch: Finding[] = await response.json();
    if (!Array.isArray(batch) || batch.length > pageSize) {
      throw new ApiError('Invalid findings pagination response.', 502, 'FINDINGS_PAGE_INVALID');
    }
    for (const finding of batch) {
      if (!finding || typeof finding.id !== 'string' || finding.scan_id !== scanId || seen.has(finding.id)) {
        throw new ApiError('Inconsistent findings pagination.', 502, 'FINDINGS_PAGE_INCONSISTENT');
      }
      seen.add(finding.id);
      all.push(finding);
    }
    if (batch.length < pageSize) return all;
  }
  throw new ApiError(
    'Findings exceed the supported display limit; results are incomplete.',
    413,
    'FINDINGS_PAGE_LIMIT',
  );
}

export async function listScans(limit = 20, offset = 0, signal = AbortSignal.timeout(15000)): Promise<Scan[]> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  const response = await apiFetch(`/api/v1/scans?${params.toString()}`, {
    cache: 'no-store', signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch repository scans');
  }

  return response.json();
}

export async function fetchScanTelemetry(scanId: string): Promise<ScanTelemetry> {
  const response = await apiFetch(`/api/v1/scans/${scanId}/telemetry`, {
    cache: 'no-store', signal: AbortSignal.timeout(15000),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch scan telemetry');
  }

  const telemetry: ScanTelemetry = await response.json();
  if (!telemetry || telemetry.scan_id !== scanId) throw new ApiError('Telemetry response identity mismatch.', 502, 'SCAN_IDENTITY_MISMATCH');
  return telemetry;
}

/* ========================================================================= */
/* Findings & Remediation API                                                */
/* ========================================================================= */

export async function fetchFinding(findingId: string, signal?: AbortSignal): Promise<Finding> {
  const response = await apiFetch(`/api/v1/findings/${findingId}`, {
    cache: 'no-store', signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch finding');
  }

  return response.json();
}

const REMEDIATION_POLL_INTERVAL_MS = 1000;
const REMEDIATION_POLL_ATTEMPTS = 300;
const TERMINAL_JOB_STATES = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT']);

function isRemediationAccepted(value: unknown): value is RemediationAccepted {
  return Boolean(
    value &&
      typeof value === 'object' &&
      'job_id' in value &&
      typeof (value as RemediationAccepted).job_id === 'string'
  );
}

export async function listJobs(limit = 100, cursor?: string): Promise<JobCollection> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (cursor) params.set('cursor', cursor);
  const response = await apiFetch(`/api/v1/jobs?${params.toString()}`, { cache: 'no-store' });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Failed to restore job history');
  return response.json();
}

export async function fetchJob(jobId: string): Promise<JobResource> {
  const response = await apiFetch(`/api/v1/jobs/${jobId}`, { cache: 'no-store' });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Failed to fetch job status');
  return response.json();
}

export async function fetchJobResult<T>(jobId: string): Promise<T> {
  const response = await apiFetch(`/api/v1/jobs/${jobId}/result`, { cache: 'no-store' });
  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch job result');
  }
  return response.json();
}

async function resolveRemediationResponse<T>(response: Response, failureLabel: string, findingId: string, workKind: string): Promise<T> {
  if (!response.ok) {
    throw await apiErrorFromResponse(response, failureLabel);
  }
  const value: unknown = await response.json();
  const validate = (result: unknown): T => {
    if (!result || typeof result !== 'object' || !('finding_id' in result) || result.finding_id !== findingId) {
      throw new Error('Remediation result does not match the selected finding.');
    }
    if (workKind === 'PATCH_GENERATION') {
      const proposal = (result as PatchWorkflowResult).proposal;
      if (!proposal || proposal.finding_id !== findingId || !proposal.id) {
        throw new Error('Remediation patch does not match the selected finding.');
      }
    }
    return result as T;
  };
  if (!isRemediationAccepted(value)) return validate(value);

  for (let attempt = 0; attempt < REMEDIATION_POLL_ATTEMPTS; attempt += 1) {
    const job = await fetchJob(value.job_id);
    if (job.id !== value.job_id || job.resource_type !== 'FINDING' ||
        job.resource_id !== findingId || job.work_kind !== workKind) {
      throw new Error('Remediation job does not match the selected finding and operation.');
    }
    if (job.state === 'SUCCEEDED') return validate(await fetchJobResult<T>(job.id));
    if (TERMINAL_JOB_STATES.has(job.state)) {
      const failure = job.failures.at(-1)?.message;
      throw new Error(failure || `${failureLabel}: job ended in ${job.state.toLowerCase()}`);
    }
    await new Promise((resolve) => setTimeout(resolve, REMEDIATION_POLL_INTERVAL_MS));
  }
  throw new Error(`${failureLabel}: job is still running; retry to restore its durable result`);
}

export interface RemediationCapability {
  mode: string;
  research: boolean;
  plan: boolean;
  patch: boolean;
  revision: boolean;
  revision_command?: string | null;
  reason: string | null;
  guidance: string | null;
}

export async function fetchRemediationCapability(findingId: string): Promise<RemediationCapability> {
  const response = await apiFetch(`/api/v1/findings/${encodeURIComponent(findingId)}/remediation-capability`, {
    cache: 'no-store', signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Remediation availability could not be checked');
  const value = await response.json() as RemediationCapability;
  if (!value || typeof value.mode !== 'string' ||
      !(['research', 'plan', 'patch', 'revision'] as const).every(key => typeof value[key] === 'boolean')) {
    throw new Error('Invalid remediation availability response.');
  }
  return value;
}

export async function requestFindingResearch(findingId: string): Promise<ResearchResult> {
  const response = await apiFetch(`/api/v1/findings/${findingId}/research`, {
    method: 'POST',
    headers: { Prefer: 'respond-async' },
  });
  return resolveRemediationResponse<ResearchResult>(response, 'Failed to research finding', findingId, 'RESEARCH');
}

export async function requestFixPlan(findingId: string): Promise<FixPlan> {
  const response = await apiFetch(`/api/v1/findings/${findingId}/plan`, {
    method: 'POST',
    headers: { Prefer: 'respond-async' },
  });
  return resolveRemediationResponse<FixPlan>(response, 'Failed to generate fix plan', findingId, 'FIX_PLAN');
}

export async function requestPatchGeneration(findingId: string): Promise<PatchWorkflowResult> {
  const response = await apiFetch(`/api/v1/findings/${findingId}/patch`, {
    method: 'POST',
    headers: { Prefer: 'respond-async' },
  });
  return resolveRemediationResponse<PatchWorkflowResult>(response, 'Failed to generate patch', findingId, 'PATCH_GENERATION');
}

/* ========================================================================= */
/* Patches & Human-in-the-Loop Review API                                    */
/* ========================================================================= */

export async function fetchPatch(patchId: string): Promise<PatchResponse> {
  const response = await apiFetch(`/api/v1/patches/${patchId}`, {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch patch');
  }

  return response.json();
}

export async function fetchScanPatches(scanId: string): Promise<PatchResponse[]> {
  // The patch list is paginated server-side. Recover the complete supported
  // history instead of silently treating the first 100 rows as all patches.
  const pageSize = 500;
  const maxPages = 20;
  const patches: PatchResponse[] = [];
  const seen = new Set<string>();
  for (let page = 0; page < maxPages; page += 1) {
    const params = new URLSearchParams({
      limit: String(pageSize),
      offset: String(page * pageSize),
    });
    const response = await apiFetch(
      `/api/v1/patches/scan/${encodeURIComponent(scanId)}?${params}`,
      { cache: 'no-store' },
    );
    if (!response.ok) {
      throw await apiErrorFromResponse(response, 'Failed to fetch scan patches');
    }
    const batch: unknown = await response.json();
    if (!Array.isArray(batch) || batch.length > pageSize) {
      throw new ApiError('Invalid patch history pagination response.', 502, 'PATCH_PAGE_INVALID');
    }
    for (const patch of batch) {
      if (!patch || typeof patch.id !== 'string' || seen.has(patch.id)) {
        throw new ApiError('Inconsistent patch history pagination.', 502, 'PATCH_PAGE_INCONSISTENT');
      }
      seen.add(patch.id);
      patches.push(patch as PatchResponse);
    }
    if (batch.length < pageSize) return patches;
  }
  throw new ApiError(
    'Patch history exceeds the supported display limit; results are incomplete.',
    413,
    'PATCH_PAGE_LIMIT',
  );
}

export async function approvePatch(
  patchId: string,
  payload: PatchReviewRequest = {}
): Promise<PatchResponse> {
  const response = await apiFetch(`/api/v1/patches/${patchId}/approve`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to approve patch');
  }

  return response.json();
}

export async function rejectPatch(
  patchId: string,
  payload: PatchRejectRequest
): Promise<PatchResponse> {
  const response = await apiFetch(`/api/v1/patches/${patchId}/reject`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to reject patch');
  }

  return response.json();
}

export async function revisePatch(
  patchId: string,
  payload: PatchReviseRequest
): Promise<PatchResponse> {
  const response = await apiFetch(`/api/v1/patches/${patchId}/revise`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (response.status === 503) {
    const error = await apiErrorFromResponse(response, 'Failed to request patch revision');
    if (error.errorCode !== 'REVISION_QUEUED') throw error;
    const location = response.headers.get('Location') || '';
    const jobMatch = /^\/api\/v1\/jobs\/([0-9a-f-]{36})$/i.exec(location);
    if (!jobMatch) {
      throw new ApiError('Queued revision has no valid job reference.', 502, 'REVISION_JOB_INVALID');
    }
    const jobId = jobMatch[1];
    for (let attempt = 0; attempt < REMEDIATION_POLL_ATTEMPTS; attempt += 1) {
      const job = await fetchJob(jobId);
      if (job.id !== jobId || job.resource_type !== 'PATCH_REVISION' || job.resource_id !== patchId || job.work_kind !== 'PATCH_GENERATION') {
        throw new ApiError('Revision job does not match the requested parent.', 502, 'REVISION_PROVENANCE_MISMATCH');
      }
      if (job.state === 'SUCCEEDED') {
        const childId = job.outcome_detail?.patch_id;
        if (typeof childId !== 'string' || !childId) {
          throw new ApiError('Completed revision has no persisted child patch.', 502, 'REVISION_RESULT_INVALID');
        }
        const child = await fetchPatch(childId);
        if (child.id !== childId || child.parent_patch_id !== patchId) {
          throw new ApiError('Completed revision does not match the requested patch.', 502, 'REVISION_PROVENANCE_MISMATCH');
        }
        return child;
      }
      if (TERMINAL_JOB_STATES.has(job.state)) {
        throw new Error(
          job.failures.at(-1)?.message || `Patch revision ended in ${job.state.toLowerCase()}.`
        );
      }
      await new Promise((resolve) => setTimeout(resolve, REMEDIATION_POLL_INTERVAL_MS));
    }
    throw new ApiError(
      'Revision remains queued; inspect its durable job status before retrying.',
      504,
      'REVISION_STILL_QUEUED',
    );
  }

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to request patch revision');
  }

  const patch: PatchResponse = await response.json();
  if (patch.parent_patch_id !== patchId) {
    throw new ApiError('Revision does not belong to the requested parent patch.', 502, 'REVISION_PROVENANCE_MISMATCH');
  }
  return patch;
}

/* ========================================================================= */
/* Safe GitHub Delivery API (Phase 5)                                         */
/* ========================================================================= */

export async function fetchDeliveryPreview(patchId: string): Promise<DeliveryPreviewResponse> {
  const response = await apiFetch(`/api/v1/patches/${patchId}/delivery-preview`, {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch delivery preview');
  }

  return response.json();
}

export async function requestDelivery(
  patchId: string,
  payload: DeliveryRequest = { requested_by: 'user' }
): Promise<DeliveryResponse> {
  const response = await apiFetch(`/api/v1/patches/${patchId}/deliver`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Delivery failed');
  }

  return response.json();
}

export async function fetchDelivery(deliveryId: string): Promise<DeliveryResponse> {
  const response = await apiFetch(`/api/v1/deliveries/${deliveryId}`, {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch delivery status');
  }

  return response.json();
}

export async function fetchDeliveryByPatch(patchId: string): Promise<DeliveryResponse | null> {
  const response = await apiFetch(`/api/v1/deliveries/patch/${patchId}`, {
    cache: 'no-store',
  });

  if (response.status === 404 || response.status === 204) {
    return null;
  }
  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch delivery status');
  }

  return response.json();
}

/* ========================================================================= */
/* Change Intelligence & PR Impact Analysis API (Phase 6)                    */
/* ========================================================================= */

export async function startChangeAnalysis(
  payload: ChangeAnalysisRequest
): Promise<ChangeAnalysisResponse> {
  const response = await apiFetch('/api/v1/change-analyses', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to start change analysis');
  }

  return response.json();
}

export async function startChangeAnalysisFromPR(
  payload: ChangeAnalysisPRRequest
): Promise<ChangeAnalysisResponse> {
  const response = await apiFetch('/api/v1/change-analyses/from-pr', {
    method: 'POST',
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to resolve PR and start analysis');
  }

  return response.json();
}

export async function listChangeAnalyses(
  repositoryUrl?: string,
  limit = 20,
  offset = 0
): Promise<ChangeAnalysisSummary[]> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (repositoryUrl) params.set('repository_url', repositoryUrl);

  const response = await apiFetch(`/api/v1/change-analyses?${params.toString()}`, {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to list change analyses');
  }

  return response.json();
}

export async function fetchChangeAnalysis(
  analysisId: string,
  signal?: AbortSignal
): Promise<ChangeAnalysisResponse> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch change analysis');
  }

  return response.json();
}

export async function fetchChangeAnalysisDiff(
  analysisId: string,
  signal?: AbortSignal
): Promise<StructuralDiffResult> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/diff`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch diff results');
  }

  return response.json();
}

export async function fetchChangeAnalysisImpacts(
  analysisId: string,
  signal?: AbortSignal
): Promise<ChangeImpact[]> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/impacts`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch impacts');
  }

  return response.json();
}

export async function fetchChangeAnalysisReview(
  analysisId: string,
  signal?: AbortSignal
): Promise<ChangeReviewReport> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/review`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch review findings');
  }

  return response.json();
}

export async function fetchChangeAnalysisReport(
  analysisId: string,
  signal?: AbortSignal
): Promise<ChangeAnalysisReportResponse> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/report`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch change analysis report');
  }

  return response.json();
}

export async function fetchChangeAnalysisTelemetry(
  analysisId: string,
  signal?: AbortSignal
): Promise<ChangeAnalysisTelemetry> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/telemetry`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch change analysis telemetry');
  }

  return response.json();
}

export async function downloadChangeAnalysisMarkdown(analysisId: string, signal?: AbortSignal): Promise<string> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/markdown`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to download report markdown');
  }

  return response.text();
}

/* ========================================================================= */
/* Safe Pull Request Review Publication API (Phase 7)                         */
/* ========================================================================= */

export async function fetchReviewPublication(
  analysisId: string,
  signal?: AbortSignal
): Promise<ReviewPublicationPreviewResponse> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/review-publication`, {
    cache: 'no-store',
    signal,
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to fetch review publication');
  }

  return response.json();
}

export async function generateReviewPublicationPreview(
  analysisId: string
): Promise<ReviewPublicationPreviewResponse> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/review-publication/preview`, {
    method: 'POST',
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to generate review preview');
  }

  return response.json();
}

export async function approveReviewPublication(
  analysisId: string,
  expectedPreviewDigest: string
): Promise<ReviewPublicationPreviewResponse> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/review-publication/approve`, {
    method: 'POST',
    body: JSON.stringify({ expected_preview_digest: expectedPreviewDigest }),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to approve review publication');
  }

  return response.json();
}

export async function publishReviewPublication(
  analysisId: string,
  expectedPreviewDigest: string
): Promise<ReviewPublicationPublishResponse> {
  const response = await apiFetch(`/api/v1/change-analyses/${analysisId}/review-publication/publish`, {
    method: 'POST',
    body: JSON.stringify({ expected_preview_digest: expectedPreviewDigest }),
  });

  if (!response.ok) {
    throw await apiErrorFromResponse(response, 'Failed to publish review');
  }

  return response.json();
}

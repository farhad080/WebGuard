import type {
  AiFixPrompt,
  AiPromptTool,
  AutoFixJob,
  Finding,
  FindingFixStatusResponse,
  FixedProjectStatus,
  OwaspCategory,
  Project,
  ProjectWithLastScan,
  Scan,
  ScanComparison,
  ScanFile,
  ScanStatsResponse,
  Severity,
} from '@webguard/core';
import { ApiError, apiFetch, apiJson } from './client';

export interface User {
  id: string;
  email: string;
}

const enc = encodeURIComponent;

export interface ServerLimits {
  maxUploadMb: number;
  maxUploadBytes: number;
  maxExtractedMb?: number;
  maxExtractedBytes?: number;
  maxExtractedFiles?: number;
  analysisMaxFileBytes?: number;
  autoFixMaxUploadMb?: number;
  autoFixMaxUploadBytes?: number;
}

export const api = {
  // public server limits (MAX_UPLOAD_MB), so the uploader checks the real cap
  limits: () => apiJson<ServerLimits>('/api/limits'),

  // auth
  login: (email: string, password: string) =>
    apiJson<{ token: string }>('/api/auth/login', { method: 'POST', json: { email, password } }),
  register: (email: string, password: string) =>
    apiJson<User>('/api/auth/register', { method: 'POST', json: { email, password } }),
  me: () => apiJson<User>('/api/auth/me'),
  forgotPassword: (email: string) =>
    apiJson<{ message: string }>('/api/auth/forgot-password', { method: 'POST', json: { email } }),
  resetPassword: (token: string, password: string) =>
    apiJson<void>('/api/auth/reset-password', { method: 'POST', json: { token, password } }),

  // projects
  listProjects: () => apiJson<ProjectWithLastScan[]>('/api/projects'),
  getProject: (id: string) => apiJson<Project>(`/api/projects/${enc(id)}`),
  createProject: (name: string) =>
    apiJson<Project>('/api/projects', { method: 'POST', json: { name } }),
  renameProject: (id: string, name: string) =>
    apiJson<Project>(`/api/projects/${enc(id)}`, { method: 'PATCH', json: { name } }),
  deleteProject: (id: string) => apiJson<void>(`/api/projects/${enc(id)}`, { method: 'DELETE' }),

  // scans & findings
  listScans: (projectId: string) => apiJson<Scan[]>(`/api/projects/${enc(projectId)}/scans`),
  getScan: (id: string) => apiJson<Scan>(`/api/scans/${enc(id)}`),
  listFindings: (
    scanId: string,
    filter: { severity?: Severity[]; owaspCategory?: OwaspCategory; minConfidence?: number } = {},
  ) => {
    const q = new URLSearchParams();
    if (filter.severity?.length) q.set('severity', filter.severity.join(','));
    if (filter.owaspCategory) q.set('owaspCategory', filter.owaspCategory);
    if (filter.minConfidence !== undefined) q.set('minConfidence', String(filter.minConfidence));
    const qs = q.toString();
    return apiJson<Finding[]>(`/api/scans/${enc(scanId)}/findings${qs ? `?${qs}` : ''}`);
  },
  getFinding: (id: string) => apiJson<Finding>(`/api/findings/${enc(id)}`),
  getFindingFixStatus: (id: string) =>
    apiJson<FindingFixStatusResponse>(`/api/findings/${enc(id)}/fix`),
  startFindingFix: (id: string) =>
    apiJson<FindingFixStatusResponse>(`/api/findings/${enc(id)}/fix`, { method: 'POST' }),
  applyFindingFix: (id: string) =>
    apiJson<FindingFixStatusResponse>(`/api/findings/${enc(id)}/fix/apply`, { method: 'POST' }),
  cancelFindingFix: (id: string) =>
    apiJson<FindingFixStatusResponse>(`/api/findings/${enc(id)}/fix/cancel`, { method: 'POST' }),
  undoFindingFix: (id: string) =>
    apiJson<FindingFixStatusResponse>(`/api/findings/${enc(id)}/fix/undo`, { method: 'POST' }),
  compareScans: (scanId: string, againstId: string) =>
    apiJson<ScanComparison>(`/api/scans/${enc(scanId)}/compare?against=${enc(againstId)}`),
  /** Copy-ready AI fix prompt for one finding (template-based; WebGuard runs no AI). */
  findingAiPrompt: (findingId: string, tool: AiPromptTool) =>
    apiJson<AiFixPrompt>(`/api/findings/${enc(findingId)}/ai-prompt?tool=${enc(tool)}`),
  /** Combined prompt: every finding in a file and/or of the given severities. */
  scanAiPrompt: (
    scanId: string,
    filter: { file?: string; severity?: Severity[] },
    tool: AiPromptTool,
  ) => {
    const q = new URLSearchParams({ tool });
    if (filter.file) q.set('file', filter.file);
    if (filter.severity?.length) q.set('severity', filter.severity.join(','));
    return apiJson<AiFixPrompt>(`/api/scans/${enc(scanId)}/ai-prompt?${q.toString()}`);
  },
  /** Project Overview statistics stored with the scan (partial for a failed scan). */
  getStats: (scanId: string) => apiJson<ScanStatsResponse>(`/api/scans/${enc(scanId)}/stats`),
  /** One file of the scan's extracted copy (secret-redacted, size-capped). */
  getFile: (scanId: string, path: string) =>
    apiJson<ScanFile>(`/api/scans/${enc(scanId)}/file?path=${enc(path)}`),

  // reports
  reportHtml: (scanId: string) => apiJson<string>(`/api/scans/${enc(scanId)}/report.html`),
  /** Resolves to the PDF blob; throws ApiError(202) while the PDF is still rendering. */
  reportPdf: async (scanId: string): Promise<Blob> => {
    const res = await apiFetch(`/api/scans/${enc(scanId)}/report.pdf`);
    if (res.status === 202) {
      const retry = Number(res.headers.get('Retry-After') ?? 10);
      throw new ApiError(202, `The PDF is still being generated. Try again in ${retry}s.`);
    }
    return res.blob();
  },

  // fixed project: the original upload plus every applied fix, as one ZIP
  getFixedProjectStatus: (scanId: string) =>
    apiJson<FixedProjectStatus>(`/api/scans/${enc(scanId)}/fixed-project/status`),
  /** Resolves to the ZIP and its suggested file name (from Content-Disposition). */
  downloadFixedProject: async (scanId: string): Promise<{ blob: Blob; fileName: string }> => {
    const res = await apiFetch(`/api/scans/${enc(scanId)}/fixed-project`);
    const match = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '');
    return { blob: await res.blob(), fileName: match?.[1] ?? 'fixed-project.zip' };
  },
  /** Runs Auto-Fix on the scan's fixed project (keeps every fix already applied). */
  startScanAutoFix: (scanId: string) =>
    apiJson<AutoFixJob>(`/api/scans/${enc(scanId)}/autofix`, { method: 'POST' }),

  // auto-fix
  listAutoFixJobs: (projectId?: string) =>
    apiJson<AutoFixJob[]>(`/api/autofix${projectId ? `?projectId=${enc(projectId)}` : ''}`),
  getAutoFixJob: (jobId: string) => apiJson<AutoFixJob>(`/api/autofix/${enc(jobId)}`),
  downloadAutoFixZip: async (jobId: string): Promise<Blob> => {
    const res = await apiFetch(`/api/autofix/${enc(jobId)}/download`);
    return res.blob();
  },
};

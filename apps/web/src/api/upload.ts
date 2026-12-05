import type { AutoFixJob, Scan } from '@webguard/core';
import { ApiError, apiUrl, authHeaders, handleUnauthorized } from './client';

export interface UploadHandle<T = Scan> {
  promise: Promise<T>;
  abort: () => void;
}

function uploadZipToEndpoint<T>(
  endpoint: string,
  file: File,
  onProgress: (fraction: number) => void,
  extraFields?: Record<string, string>,
): UploadHandle<T> {
  const xhr = new XMLHttpRequest();
  const promise = new Promise<T>((resolve, reject) => {
    xhr.open('POST', apiUrl(endpoint));
    for (const [k, v] of Object.entries(authHeaders())) xhr.setRequestHeader(k, v);
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress(1);
        resolve(xhr.response as T);
        return;
      }
      handleUnauthorized(xhr.status);
      const body = xhr.response as { error?: string } | null;
      reject(new ApiError(xhr.status, body?.error ?? `Upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new ApiError(0, 'Network error during upload.'));
    xhr.onabort = () => reject(new ApiError(0, 'Upload cancelled.'));
    const form = new FormData();
    if (extraFields) {
      for (const [key, val] of Object.entries(extraFields)) form.append(key, val);
    }
    form.append('file', file, file.name);
    xhr.send(form);
  });
  return { promise, abort: () => xhr.abort() };
}

/**
 * Uploads a ZIP with XMLHttpRequest (fetch has no upload-progress events).
 * `onProgress` receives 0–1 as bytes leave the browser.
 */
export function uploadProjectZip(
  projectId: string,
  file: File,
  onProgress: (fraction: number) => void,
): UploadHandle<Scan> {
  return uploadZipToEndpoint<Scan>(
    `/api/projects/${encodeURIComponent(projectId)}/scans`,
    file,
    onProgress,
  );
}

/**
 * Uploads a `.zip` archive for WebGuard Auto-Fix (optionally linked to `projectId`).
 */
export function uploadAutoFixZip(
  file: File,
  onProgress: (fraction: number) => void,
  projectId?: string | null,
): UploadHandle<AutoFixJob> {
  const endpoint = projectId
    ? `/api/projects/${encodeURIComponent(projectId)}/autofix`
    : '/api/autofix';
  return uploadZipToEndpoint<AutoFixJob>(endpoint, file, onProgress);
}

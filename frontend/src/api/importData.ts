/**
 * API client functions for Browser Data Import (Phase 6.5 / Phase 5D.1B).
 */

import { getFrontendTimeoutConfig, request } from './client';
import type {
  ImportStatusResponse,
  ImportValidationResponse,
  ImportResultResponse,
} from './types';

export interface ImportFilesPayload {
  trafficFile?: File | null;
  alertsFile?: File | null;
}

/**
 * Retrieve data import feature configuration and file size limits.
 * Uses the standard interactive API request timeout (VITE_API_TIMEOUT_MS).
 */
export async function getImportStatus(signal?: AbortSignal): Promise<ImportStatusResponse> {
  return request<ImportStatusResponse>('/api/v1/import/status', { signal });
}

/**
 * Statelessly validate uploaded datasets without modifying Neo4j.
 * Uses the dedicated upload/import timeout budget (VITE_IMPORT_TIMEOUT_MS).
 *
 * NOTE: Does NOT manually set Content-Type header so the browser/runtime
 * automatically computes the multipart boundary.
 */
export async function validateImportFiles(
  payload: ImportFilesPayload,
  signal?: AbortSignal
): Promise<ImportValidationResponse> {
  const formData = new FormData();
  if (payload.trafficFile) {
    formData.append('traffic_file', payload.trafficFile);
  }
  if (payload.alertsFile) {
    formData.append('alerts_file', payload.alertsFile);
  }

  return request<ImportValidationResponse>('/api/v1/import/validate', {
    method: 'POST',
    body: formData,
    signal,
    timeoutMs: getFrontendTimeoutConfig().importTimeoutMs,
  });
}

/**
 * Re-validate and atomically replace active workspace data in Neo4j.
 * Uses the dedicated upload/import timeout budget (VITE_IMPORT_TIMEOUT_MS).
 * Never automatically retried by the frontend client.
 *
 * NOTE: Does NOT manually set Content-Type header so the browser/runtime
 * automatically computes the multipart boundary.
 */
export async function importWorkspaceData(
  payload: ImportFilesPayload,
  signal?: AbortSignal
): Promise<ImportResultResponse> {
  const formData = new FormData();
  if (payload.trafficFile) {
    formData.append('traffic_file', payload.trafficFile);
  }
  if (payload.alertsFile) {
    formData.append('alerts_file', payload.alertsFile);
  }

  return request<ImportResultResponse>('/api/v1/import', {
    method: 'POST',
    body: formData,
    signal,
    timeoutMs: getFrontendTimeoutConfig().importTimeoutMs,
  });
}

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { isAbortError } from '../../api/client';
import { getFlowObservation } from '../../api/observations';
import type {
  FlowObservationDetailResponse,
  FlowObservationTriageItemResponse,
} from '../../api/types';
import {
  describeObservationDetailApiError,
  type CorrelationErrorSummary,
} from '../../utils/correlationHelpers';
import { Tag } from '../common/Badge';
import { Modal } from '../common/Modal';
import { FlowObservationDetailPanel } from '../correlations/FlowObservationDetailPanel';

interface FlowObservationDetailModalProps {
  target: FlowObservationTriageItemResponse | null;
  onClose: () => void;
}

interface FlowObservationDetailModalContentProps {
  target: FlowObservationTriageItemResponse;
  onClose: () => void;
}

interface DetailSlotState {
  target: FlowObservationTriageItemResponse;
  status: 'idle' | 'success' | 'error';
  data: FlowObservationDetailResponse | null;
  error: CorrelationErrorSummary | null;
}

function createIdleSlot(target: FlowObservationTriageItemResponse): DetailSlotState {
  return {
    target,
    status: 'idle',
    data: null,
    error: null,
  };
}

const FlowObservationDetailModalContent: React.FC<FlowObservationDetailModalContentProps> = ({
  target,
  onClose,
}) => {
  const [slot, setSlot] = useState<DetailSlotState>(() => createIdleSlot(target));
  const [retryNonce, setRetryNonce] = useState<number>(0);
  const [copiedState, setCopiedState] = useState<{
    target: FlowObservationTriageItemResponse;
    field: string;
  } | null>(null);

  const effectiveSlot = slot.target === target ? slot : createIdleSlot(target);

  const isMountedRef = useRef<boolean>(true);
  const activeTargetRef = useRef<FlowObservationTriageItemResponse>(target);
  const reqIdRef = useRef<number>(0);
  const controllerRef = useRef<AbortController | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const abortPendingRequest = useCallback(() => {
    reqIdRef.current += 1;
    if (controllerRef.current) {
      controllerRef.current.abort();
      controllerRef.current = null;
    }
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      abortPendingRequest();
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, [abortPendingRequest]);

  useEffect(() => {
    activeTargetRef.current = target;
    return () => {
      abortPendingRequest();
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, [target, abortPendingRequest]);

  useEffect(() => {
    if (effectiveSlot.status !== 'idle') {
      return;
    }

    if (controllerRef.current) {
      controllerRef.current.abort();
    }
    const controller = new AbortController();
    controllerRef.current = controller;
    const reqId = ++reqIdRef.current;
    const currentTarget = target;

    getFlowObservation(
      currentTarget.observation_id,
      currentTarget.routing_domain_id,
      controller.signal
    )
      .then((data) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          activeTargetRef.current !== currentTarget ||
          reqIdRef.current !== reqId
        ) {
          return;
        }
        if (
          !data ||
          data.observation_id !== currentTarget.observation_id ||
          typeof data.routing_domain_id !== 'string' ||
          data.routing_domain_id.toLowerCase() !== currentTarget.routing_domain_id.toLowerCase()
        ) {
          setSlot({
            target: currentTarget,
            status: 'error',
            data: null,
            error: {
              status: null,
              title: 'FlowObservation Detail Integrity Mismatch',
              message:
                'The returned FlowObservation detail did not match the selected observation identity or RoutingDomain. Retry or inspect backend logs.',
              canRetry: true,
            },
          });
          return;
        }
        setSlot({
          target: currentTarget,
          status: 'success',
          data,
          error: null,
        });
      })
      .catch((err: unknown) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          activeTargetRef.current !== currentTarget ||
          reqIdRef.current !== reqId ||
          isAbortError(err)
        ) {
          return;
        }
        setSlot({
          target: currentTarget,
          status: 'error',
          data: null,
          error: describeObservationDetailApiError(err, {
            entityKind: 'FlowObservation',
            entityId: currentTarget.observation_id,
            routingDomainId: currentTarget.routing_domain_id,
          }),
        });
      });

    return () => {
      reqIdRef.current += 1;
      controller.abort();
      if (controllerRef.current === controller) {
        controllerRef.current = null;
      }
    };
  }, [target, effectiveSlot.status, retryNonce]);

  const handleClose = () => {
    abortPendingRequest();
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    setCopiedState(null);
    onClose();
  };

  const handleRetry = () => {
    setSlot(createIdleSlot(target));
    setRetryNonce((n) => n + 1);
  };

  const handleCopyField = (fieldKey: string, text: string) => {
    if (!navigator.clipboard?.writeText) {
      return;
    }
    const currentTarget = target;
    navigator.clipboard
      .writeText(text)
      .then(() => {
        if (!isMountedRef.current || activeTargetRef.current !== currentTarget) {
          return;
        }
        setCopiedState({ target: currentTarget, field: fieldKey });
        if (copyTimerRef.current !== null) {
          window.clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = window.setTimeout(() => {
          if (!isMountedRef.current) {
            return;
          }
          setCopiedState(null);
          copyTimerRef.current = null;
        }, 2000);
      })
      .catch(() => {
        // Ignore clipboard permission errors cleanly
      });
  };

  const isFieldCopied = (fieldKey: string) =>
    copiedState?.target === target && copiedState.field === fieldKey;

  return (
    <Modal
      isOpen={true}
      onClose={handleClose}
      title="Zeek FlowObservation Forensic Detail"
      maxWidth="840px"
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.6rem',
          }}
        >
          <Tag
            label={
              target.has_persisted_correlation
                ? 'Persisted link present'
                : 'No persisted link recorded'
            }
            variant={target.has_persisted_correlation ? 'emerald' : 'slate'}
          />
          <span className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            RoutingDomain: {target.routing_domain_id}
          </span>
        </div>

        {!target.has_persisted_correlation && (
          <div className="info-banner" role="note">
            <span>ℹ</span>
            <div>
              <strong>No Persisted Correlation Edge Recorded:</strong> This Zeek FlowObservation can
              be investigated independently using forensic connection metrics. The absence of a
              persisted <code>CORRELATED_WITH</code> relationship does not establish a correlation
              decision (<code>REJECTED</code>, <code>AMBIGUOUS</code>, <code>INSUFFICIENT</code>) or
              a benign security verdict.
            </div>
          </div>
        )}

        <FlowObservationDetailPanel
          data={effectiveSlot.data}
          loading={effectiveSlot.status === 'idle'}
          error={effectiveSlot.error}
          onRetry={handleRetry}
          isFieldCopied={isFieldCopied}
          onCopyField={handleCopyField}
        />

        <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: '0.25rem' }}>
          <button type="button" className="btn-secondary" onClick={handleClose}>
            Close
          </button>
        </div>
      </div>
    </Modal>
  );
};

/**
 * Independent Zeek FlowObservation detail inspector modal reusing FlowObservationDetailPanel.
 * Operates without requiring a persisted CORRELATED_WITH relationship or Suricata AlertEvent.
 */
export const FlowObservationDetailModal: React.FC<FlowObservationDetailModalProps> = ({
  target,
  onClose,
}) => {
  if (!target) {
    return null;
  }
  return <FlowObservationDetailModalContent target={target} onClose={onClose} />;
};

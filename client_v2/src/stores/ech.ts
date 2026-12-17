import { untrack } from 'solid-js';
import { createStore } from 'solid-js/store';
import { customFetch } from 'panel/api/customFetch';
import type { ECHCheckResult, ECHInfo, UpstreamECHStatus } from 'panel/api/model';

type ECHState = {
    info: ECHInfo | null;
    check: ECHCheckResult | null;
    statuses: UpstreamECHStatus[];
    processingInfo: boolean;
    processingCheck: boolean;
    processingStatuses: boolean;
    error: string;
};

const initialState: ECHState = {
    info: null,
    check: null,
    statuses: [],
    processingInfo: false,
    processingCheck: false,
    processingStatuses: false,
    error: '',
};

const [state, setState] = createStore<ECHState>(initialState);

const errorText = (error: unknown): string => {
    const message = error instanceof Error ? error.message : String(error);
    const parts = message.split(' | ');
    return parts.length >= 3 ? parts.slice(1, -1).join(' | ') : message;
};

export const getECHInfo = async () => {
    setState({ processingInfo: true, error: '' });
    try {
        const info = await customFetch<ECHInfo>('control/ech/info', { method: 'GET' });
        setState({ info, processingInfo: false });
    } catch (error) {
        setState({ processingInfo: false, error: errorText(error) });
    }
};

export const runECHCheck = async (name: string, clientId: string) => {
    setState({ processingCheck: true, error: '' });
    try {
        const check = await customFetch<ECHCheckResult>('control/ech/check', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, client_id: clientId }),
        });
        setState({ check, processingCheck: false });
    } catch (error) {
        setState({ processingCheck: false, error: errorText(error) });
    }
};

export const getUpstreamECHStatuses = async () => {
    setState({ processingStatuses: true });
    try {
        const response = await customFetch<{ statuses?: UpstreamECHStatus[] }>(
            'control/upstream_ech/status',
            { method: 'GET' },
        );
        setState({ statuses: response.statuses ?? [], processingStatuses: false });
    } catch {
        setState({ statuses: [], processingStatuses: false });
    }
};

export const clearECHCheck = () => setState({ check: null, error: '' });

export const echState = untrack(() => state);

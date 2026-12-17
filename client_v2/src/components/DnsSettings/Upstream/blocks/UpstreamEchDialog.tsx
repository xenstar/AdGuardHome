import { createEffect, createSignal, For, Show, type Accessor } from 'solid-js';

import intl from 'panel/common/intl';
import { Input } from 'panel/common/controls/Input';
import { Select } from 'panel/common/controls/Select';
import { Button } from 'panel/common/ui/Button';
import { ConfigDialog } from 'panel/common/ui/ConfigDialog';
import { dnsConfigState, setDnsConfig } from 'panel/stores/dnsConfig';
import { echState, getUpstreamECHStatuses } from 'panel/stores/ech';
import type { UpstreamECHConfig } from 'panel/api/model';
import theme from 'panel/lib/theme';

import s from './UpstreamEchDialog.module.pcss';

type Props = {
    open: Accessor<boolean>;
    onClose: () => void;
    processing: boolean;
};

type ECHMode = 'off' | 'auto' | 'required';

const getModeOptions = (): { label: string; value: ECHMode }[] => [
    { label: intl.getMessage('ech_mode_off'), value: 'off' },
    { label: intl.getMessage('ech_mode_auto'), value: 'auto' },
    { label: intl.getMessage('ech_mode_required'), value: 'required' },
];

const emptyEntry = (): UpstreamECHConfig => ({
    upstream: '',
    mode: 'off',
    config_list: '',
    discovery: '',
});

export const UpstreamEchDialog = (props: Props) => {
    const [entries, setEntries] = createSignal<UpstreamECHConfig[]>([]);
    const [error, setError] = createSignal('');

    createEffect(() => {
        if (!props.open()) return;

        setEntries(
            (dnsConfigState.upstream_ech ?? []).map((entry) => ({
                ...entry,
                mode: entry.mode ?? 'off',
                config_list: entry.config_list ?? '',
                discovery: entry.discovery ?? '',
            })),
        );
        setError('');
        void getUpstreamECHStatuses();
    });

    const addEntry = () => setEntries((prev) => [...prev, emptyEntry()]);

    const removeEntry = (index: number) => setEntries((prev) => prev.filter((_, i) => i !== index));

    const updateEntry = <K extends keyof UpstreamECHConfig>(
        index: number,
        field: K,
        value: UpstreamECHConfig[K],
    ) => {
        setError('');
        setEntries((prev) =>
            prev.map((entry, i) => (i === index ? { ...entry, [field]: value } : entry)),
        );
    };

    const save = async () => {
        const normalized = entries().map((entry) => ({
            upstream: entry.upstream.trim(),
            mode: entry.mode ?? 'off',
            config_list: entry.config_list?.trim() ?? '',
            discovery: entry.discovery?.trim() ?? '',
        }));

        if (normalized.some((entry) => !entry.upstream)) {
            setError(intl.getMessage('ech_upstream_required'));
            return;
        }

        await setDnsConfig({ upstream_ech: normalized });
        await getUpstreamECHStatuses();
        props.onClose();
    };

    const statusFor = (upstream: string) =>
        echState.statuses.find((status) => status.upstream === upstream.trim());

    return (
        <ConfigDialog
            open={props.open()}
            title={intl.getMessage('ech_upstream_dialog_title')}
            description={
                <div class={s.description}>
                    <p>{intl.getMessage('ech_upstream_dialog_desc')}</p>
                    <p>{intl.getMessage('ech_upstream_dialog_warning')}</p>
                </div>
            }
            onClose={props.onClose}
            onSubmit={() => void save()}
            processing={props.processing}
        >
            <div class={s.entries}>
                <For each={entries()}>
                    {(entry, index) => {
                        const status = () => statusFor(entry.upstream);

                        return (
                            <div class={s.entry}>
                                <div class={s.entryHeader}>
                                    <strong>
                                        {intl.getMessage('ech_upstream_entry', {
                                            number: index() + 1,
                                        })}
                                    </strong>
                                    <Button
                                        type="button"
                                        variant="secondary-danger"
                                        size="small"
                                        compact
                                        onClick={() => removeEntry(index())}
                                    >
                                        {intl.getMessage('remove')}
                                    </Button>
                                </div>

                                <Input
                                    id={`upstream_ech_upstream_${index()}`}
                                    label={intl.getMessage('ech_upstream_address')}
                                    value={entry.upstream}
                                    onChange={(e) =>
                                        updateEntry(
                                            index(),
                                            'upstream',
                                            (e.target as HTMLInputElement).value,
                                        )
                                    }
                                    placeholder="https://dns.example/dns-query"
                                    size="medium"
                                    onCard
                                />

                                <div class={s.modeField}>
                                    <label for={`upstream_ech_mode_${index()}`}>
                                        {intl.getMessage('ech_mode')}
                                    </label>
                                    <Select
                                        id={`upstream_ech_mode_${index()}`}
                                        options={getModeOptions()}
                                        value={getModeOptions().find(
                                            (option) => option.value === (entry.mode ?? 'off'),
                                        )}
                                        onChange={(option) =>
                                            updateEntry(index(), 'mode', option.value)
                                        }
                                        size="medium"
                                        onCard
                                    />
                                </div>

                                <Input
                                    id={`upstream_ech_config_${index()}`}
                                    label={intl.getMessage('ech_config_list_label')}
                                    value={entry.config_list ?? ''}
                                    onChange={(e) =>
                                        updateEntry(
                                            index(),
                                            'config_list',
                                            (e.target as HTMLInputElement).value,
                                        )
                                    }
                                    placeholder={intl.getMessage('ech_config_list_optional')}
                                    size="medium"
                                    onCard
                                />

                                <Input
                                    id={`upstream_ech_discovery_${index()}`}
                                    label={intl.getMessage('ech_discovery_label')}
                                    value={entry.discovery ?? ''}
                                    onChange={(e) =>
                                        updateEntry(
                                            index(),
                                            'discovery',
                                            (e.target as HTMLInputElement).value,
                                        )
                                    }
                                    placeholder="tls://1.1.1.1"
                                    size="medium"
                                    onCard
                                />

                                <Show when={entry.mode !== 'off' && status()}>
                                    {(current) => (
                                        <div class={s.status}>
                                            <span>
                                                {intl.getMessage('ech_status_config')}:{' '}
                                                {current().config_ready
                                                    ? intl.getMessage('yes')
                                                    : intl.getMessage('no')}
                                            </span>
                                            <span>
                                                {intl.getMessage('ech_status_accepted')}:{' '}
                                                {current().ech_accepted
                                                    ? intl.getMessage('yes')
                                                    : intl.getMessage('no')}
                                            </span>
                                            <span>
                                                {intl.getMessage('ech_status_rejected')}:{' '}
                                                {current().rejected
                                                    ? intl.getMessage('yes')
                                                    : intl.getMessage('no')}
                                            </span>
                                            <Show when={current().last_error}>
                                                <span class={theme.status.statusYellow}>
                                                    {current().last_error}
                                                </span>
                                            </Show>
                                        </div>
                                    )}
                                </Show>
                            </div>
                        );
                    }}
                </For>
            </div>

            <Button variant="secondary" size="small" onClick={addEntry} class={s.addButton}>
                {intl.getMessage('ech_upstream_add')}
            </Button>

            <Show when={error()}>
                <p class={theme.status.statusYellow}>{error()}</p>
            </Show>

            <p class={s.hint}>{intl.getMessage('ech_upstream_discovery_note')}</p>
        </ConfigDialog>
    );
};

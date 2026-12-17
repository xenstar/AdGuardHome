import { createEffect, createSignal, For, onMount, Show } from 'solid-js';
import cn from 'clsx';

import intl from 'panel/common/intl';
import { Input } from 'panel/common/controls/Input';
import { Button } from 'panel/common/ui/Button';
import { CopiedText } from 'panel/common/ui/CopiedText';
import { SettingRow } from 'panel/common/ui/SettingRow';
import { encryptionState, setTlsConfig } from 'panel/stores/encryption';
import { clearECHCheck, echState, getECHInfo, runECHCheck } from 'panel/stores/ech';
import theme from 'panel/lib/theme';

import s from './EchSettingsSection.module.pcss';

const recordSummary = (record: {
    rcode?: string;
    error?: string;
    records?: string[];
    aliases?: string[];
    ech_config_list?: string;
    queried: boolean;
    transport_ok: boolean;
    has_ech: boolean;
}) => {
    if (!record.queried) return intl.getMessage('ech_not_queried');
    if (!record.transport_ok) return record.error || intl.getMessage('ech_transport_failed');
    return [
        record.rcode,
        record.has_ech
            ? intl.getMessage('ech_record_has_ech')
            : intl.getMessage('ech_record_no_ech'),
    ]
        .filter(Boolean)
        .join(' — ');
};

export const EchSettingsSection = () => {
    const [incomingEnabled, setIncomingEnabled] = createSignal(!!encryptionState.ech_enabled);
    const [configFile, setConfigFile] = createSignal(encryptionState.ech_config_file || '');
    const [checkName, setCheckName] = createSignal('cloudflare.com');
    const [clientId, setClientId] = createSignal('');
    const [saveError, setSaveError] = createSignal('');

    onMount(() => {
        void getECHInfo();
    });

    createEffect(() => {
        if (encryptionState.processingConfig) return;
        setIncomingEnabled(!!encryptionState.ech_enabled);
        setConfigFile(encryptionState.ech_config_file || '');
    });

    const saveIncoming = async () => {
        setSaveError('');
        if (incomingEnabled() && !configFile().trim()) {
            setSaveError(intl.getMessage('ech_config_file_required'));
            return;
        }

        const result = await setTlsConfig(
            {
                ech_enabled: incomingEnabled(),
                ech_config_file: configFile().trim(),
            },
            { suppressErrorToast: true },
        );
        if ('error' in result) {
            setSaveError(result.error);
            return;
        }

        await getECHInfo();
    };

    const runCheck = async () => {
        clearECHCheck();
        await runECHCheck(checkName().trim(), clientId().trim());
    };

    return (
        <section class={s.section} aria-labelledby="ech-heading">
            <h2
                id="ech-heading"
                class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}
            >
                {intl.getMessage('ech_title')}
            </h2>

            <p class={cn(theme.text.t3, s.intro)}>{intl.getMessage('ech_intro')}</p>

            <SettingRow
                id="incoming_ech"
                variant="switch"
                title={intl.getMessage('ech_incoming_title')}
                description={intl.getMessage('ech_incoming_desc')}
                checked={incomingEnabled()}
                disabled={!encryptionState.enabled || encryptionState.processingConfig}
                onChange={setIncomingEnabled}
            />

            <div class={s.panel}>
                <Input
                    id="ech_config_file"
                    label={intl.getMessage('ech_config_file_label')}
                    placeholder="/opt/AdGuardHome/ech.json"
                    value={configFile()}
                    onChange={(e) => setConfigFile((e.target as HTMLInputElement).value)}
                    disabled={!encryptionState.enabled || encryptionState.processingConfig}
                    errorMessage={saveError()}
                    size="large"
                    onCard
                    data-testid="ech-config-file"
                />
                <div class={s.actions}>
                    <Button
                        variant="primary"
                        disabled={!encryptionState.enabled || encryptionState.processingConfig}
                        onClick={() => void saveIncoming()}
                        data-testid="ech-save-incoming"
                    >
                        {intl.getMessage('save')}
                    </Button>
                </div>
                <p class={cn(theme.text.t3, s.hint)}>{intl.getMessage('ech_reverse_proxy_note')}</p>
            </div>

            <Show when={echState.info}>
                {(info) => (
                    <div class={s.panel}>
                        <div class={s.statusGrid}>
                            <div>
                                <span class={s.label}>
                                    {intl.getMessage('ech_listener_status')}
                                </span>
                                <span>
                                    {info().listener_ech_active
                                        ? intl.getMessage('ech_active')
                                        : intl.getMessage('ech_inactive')}
                                </span>
                            </div>
                            <div>
                                <span class={s.label}>{intl.getMessage('ech_cert_status')}</span>
                                <span>
                                    {info().cert_trusted
                                        ? intl.getMessage('ech_cert_trusted')
                                        : intl.getMessage('ech_cert_untrusted')}
                                </span>
                            </div>
                        </div>

                        <Show when={info().notice}>
                            <p class={cn(theme.text.t3, theme.status.statusYellow, s.notice)}>
                                {info().notice}
                            </p>
                        </Show>

                        <Show when={info().doh_url}>
                            <div class={s.field}>
                                <span class={s.label}>{intl.getMessage('ech_doh_url')}</span>
                                <CopiedText text={info().doh_url!} />
                            </div>
                        </Show>

                        <Show when={info().ech_config_list}>
                            <div class={s.field}>
                                <span class={s.label}>{intl.getMessage('ech_public_config')}</span>
                                <CopiedText text={info().ech_config_list!} />
                            </div>
                        </Show>

                        <p class={cn(theme.text.t3, s.hint)}>
                            {intl.getMessage('ech_browser_guidance')}
                        </p>
                    </div>
                )}
            </Show>

            <div class={s.panel}>
                <h3 class={s.subheading}>{intl.getMessage('ech_diagnostic_title')}</h3>
                <p class={cn(theme.text.t3, s.hint)}>{intl.getMessage('ech_diagnostic_desc')}</p>

                <div class={s.diagnosticInputs}>
                    <Input
                        id="ech_check_name"
                        label={intl.getMessage('ech_check_name')}
                        value={checkName()}
                        onChange={(e) => setCheckName((e.target as HTMLInputElement).value)}
                        placeholder="cloudflare.com"
                        size="medium"
                        onCard
                    />
                    <Input
                        id="ech_check_client"
                        label={intl.getMessage('ech_check_client')}
                        value={clientId()}
                        onChange={(e) => setClientId((e.target as HTMLInputElement).value)}
                        placeholder={intl.getMessage('ech_check_client_placeholder')}
                        size="medium"
                        onCard
                    />
                    <Button
                        variant="secondary"
                        disabled={echState.processingCheck}
                        onClick={() => void runCheck()}
                        data-testid="ech-run-check"
                    >
                        {echState.processingCheck
                            ? intl.getMessage('ech_checking')
                            : intl.getMessage('ech_run_check')}
                    </Button>
                </div>

                <Show when={echState.error}>
                    <p class={cn(theme.text.t3, theme.status.statusYellow, s.notice)}>
                        {echState.error}
                    </p>
                </Show>

                <Show when={echState.check}>
                    {(result) => (
                        <div class={s.result} aria-live="polite">
                            <div class={s.resultRow}>
                                <span class={s.label}>{intl.getMessage('ech_transport')}</span>
                                <span>
                                    {result().transport_ok
                                        ? intl.getMessage('ech_transport_ok')
                                        : result().transport_error ||
                                          intl.getMessage('ech_transport_failed')}
                                </span>
                            </div>
                            <div class={s.resultRow}>
                                <span class={s.label}>{intl.getMessage('ech_cert_status')}</span>
                                <span>
                                    {result().certificate_trusted
                                        ? intl.getMessage('ech_cert_trusted')
                                        : intl.getMessage('ech_cert_untrusted')}
                                </span>
                            </div>
                            <div class={s.resultRow}>
                                <span class={s.label}>{intl.getMessage('ech_filtering')}</span>
                                <span>
                                    {!result().filtering.checked
                                        ? intl.getMessage('ech_filter_not_checked')
                                        : result().filtering.filtered
                                          ? intl.getMessage('ech_filtered')
                                          : intl.getMessage('ech_not_filtered')}
                                </span>
                            </div>
                            <Show when={(result().filtering.rules ?? []).length > 0}>
                                <ul class={s.rules}>
                                    <For each={result().filtering.rules}>
                                        {(rule) => <li>{rule}</li>}
                                    </For>
                                </ul>
                            </Show>
                            <div class={s.resultRow}>
                                <span class={s.label}>HTTPS</span>
                                <span>{recordSummary(result().https)}</span>
                            </div>
                            <For each={result().https.records ?? []}>
                                {(record) => <code class={s.record}>{record}</code>}
                            </For>
                            <div class={s.resultRow}>
                                <span class={s.label}>SVCB</span>
                                <span>{recordSummary(result().svcb)}</span>
                            </div>
                            <For each={result().svcb.records ?? []}>
                                {(record) => <code class={s.record}>{record}</code>}
                            </For>
                            <For each={result().notes ?? []}>
                                {(note) => <p class={cn(theme.text.t3, s.hint)}>{note}</p>}
                            </For>
                        </div>
                    )}
                </Show>
            </div>
        </section>
    );
};

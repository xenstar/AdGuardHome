export interface ECHInfo {
    public_name?: string;
    doh_url?: string;
    notice?: string;
    server_name?: string;
    ech_config_list?: string;
    port_https?: number;
    port_dns_over_tls?: number;
    port_dns_over_quic?: number;
    listener_ech_enabled: boolean;
    listener_ech_active: boolean;
    encryption_enabled: boolean;
    cert_trusted: boolean;
}

export interface ECHCheckRecord {
    rcode?: string;
    error?: string;
    records?: string[];
    aliases?: string[];
    ech_config_list?: string;
    queried: boolean;
    transport_ok: boolean;
    has_ech: boolean;
}

export interface ECHCheckResult {
    name: string;
    doh_url?: string;
    transport_error?: string;
    https: ECHCheckRecord;
    svcb: ECHCheckRecord;
    filtering: {
        reason?: string;
        rules?: string[];
        checked: boolean;
        filtered: boolean;
    };
    notes?: string[];
    transport_ok: boolean;
    certificate_trusted: boolean;
}

export interface UpstreamECHStatus {
    upstream: string;
    mode: string;
    last_handshake?: string;
    last_error?: string;
    config_ready: boolean;
    ech_accepted: boolean;
    rejected: boolean;
}

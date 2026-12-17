/** Encrypted Client Hello configuration for one encrypted upstream. */
export interface UpstreamECHConfig {
    /** Exact upstream address this configuration applies to. */
    upstream: string;
    /** ECH policy for the upstream. */
    mode?: 'off' | 'auto' | 'required';
    /** Base64-encoded ECHConfigList. */
    config_list?: string;
    /** Independently trusted encrypted resolver used for HTTPS/SVCB discovery. */
    discovery?: string;
}

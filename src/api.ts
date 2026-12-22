// Capa fina sobre los comandos de Tauri. Los tipos reflejan el JSON que emite el backend en Rust.
import { invoke } from "@tauri-apps/api/core";

export interface StoredAlert {
  id: number;
  ts: number;
  rule_id: string;
  severity: string;
  title: string;
  detail: string;
  source_ip: string | null;
}

export interface StoredEvent {
  id: number;
  ts: number;
  kind: string;
  source_ip: string | null;
  account: string | null;
  detail: string;
}

export interface AuditEntry {
  id: number;
  ts: number;
  action: string;
  detail: string;
}

export interface SourceStatus {
  source: string;
  state: string;
  message: string | null;
}

export interface ListeningPort {
  proto: string;
  addr: string;
  port: number;
  pid: number;
}

export const api = {
  alerts: (limit = 200) => invoke<StoredAlert[]>("get_alerts", { limit }),
  events: (limit = 200) => invoke<StoredEvent[]>("get_events", { limit }),
  audit: (limit = 100) => invoke<AuditEntry[]>("get_audit", { limit }),
  status: () => invoke<SourceStatus[]>("get_status"),
  listeners: () => invoke<ListeningPort[]>("get_listeners"),
  allowlist: () => invoke<string[]>("get_allowlist"),
  allowlistAdd: (ip: string) => invoke<string[]>("allowlist_add", { ip }),
  allowlistRemove: (ip: string) => invoke<string[]>("allowlist_remove", { ip }),
};

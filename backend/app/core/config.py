import os
from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class Settings:
    """Application settings loaded from environment with safe local defaults."""

    app_name: str = "DeepTrace AI Backend"
    version: str = "0.1.0"
    api_prefix: str = "/api"
    cors_origins: List[str] = field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000",
            ).split(",")
            if origin.strip()
        ]
    )
    dumpcap_path: str = os.getenv("DUMPCAP_PATH", r"E:\Wireshark\dumpcap.exe")
    wsl_distro: str = os.getenv("WSL_DISTRO", "Ubuntu")
    wsl_dpi_binary: str = os.getenv(
        "WSL_DPI_BINARY",
        "/mnt/e/placements/projects for resume/project 3/build-linux/dpi_engine",
    )
    max_packet_buffer: int = 500
    max_dpi_flows: int = 1000
    max_dpi_dns_records: int = 300
    max_dpi_host_records: int = 300
    max_dpi_apps: int = 128
    max_dpi_domains: int = 500
    max_dpi_icmp_records: int = 200
    max_dpi_arp_records: int = 200
    max_dpi_unsupported_records: int = 200

    # Passive Threat Detection limits and thresholds
    max_threat_sources: int = 512
    max_threat_alerts: int = 200
    threat_resolve_timeout_seconds: float = 90.0

    # ML Flow Feature Extraction limits (Step 8.1)
    max_feature_flows: int = 1000
    feature_flow_idle_timeout_seconds: float = 300.0

    # Threat Investigation & Correlation limits (bounded volatile memory)
    max_investigation_notes_per_alert: int = 50
    max_investigation_note_length: int = 1000
    max_investigation_flows: int = 150
    max_investigation_records_per_type: int = 100
    max_investigation_timeline_events: int = 250

    threat_port_scan_window_seconds: float = 30.0
    threat_port_scan_low_ports: int = 15
    threat_port_scan_low_unanswered_ratio: float = 0.6
    threat_port_scan_medium_ports: int = 25
    threat_port_scan_high_ports: int = 60
    threat_port_scan_critical_ports: int = 150
    threat_port_scan_udp_medium_ports: int = 25

    threat_conn_window_seconds: float = 60.0
    threat_conn_low_attempts: int = 50
    threat_conn_low_unanswered_ratio: float = 0.4
    threat_conn_medium_attempts: int = 100
    threat_conn_medium_unanswered_attempts: int = 75
    threat_conn_medium_unanswered_ratio: float = 0.6
    threat_conn_high_attempts: int = 200
    threat_conn_critical_attempts: int = 450

    threat_dns_window_seconds: float = 60.0
    threat_dns_low_queries: int = 80
    threat_dns_medium_queries: int = 150
    threat_dns_high_queries: int = 300
    threat_dns_low_domains: int = 45
    threat_dns_medium_domains: int = 80
    threat_dns_high_domains: int = 150
    threat_dns_low_failures: int = 15
    threat_dns_medium_failures: int = 30
    threat_dns_high_failures: int = 60

    threat_recon_window_seconds: float = 60.0
    threat_recon_arp_window_seconds: float = 30.0
    threat_recon_tcp_medium_targets: int = 15
    threat_recon_tcp_high_targets: int = 35
    threat_recon_tcp_critical_targets: int = 80
    threat_recon_icmp_low_targets: int = 15
    threat_recon_icmp_medium_targets: int = 30
    threat_recon_icmp_high_targets: int = 60
    threat_recon_arp_low_targets: int = 20
    threat_recon_arp_medium_targets: int = 40
    threat_recon_arp_high_targets: int = 80


settings = Settings()

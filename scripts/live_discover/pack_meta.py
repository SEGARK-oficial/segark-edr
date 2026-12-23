# ruff: noqa: E501 - pt-BR console text kept on one line each
"""pt-BR titles (and descriptions where the agent's pack text is in English) of the agent's
114 default-pack queries. The SQL, MITRE, cost and privilege stay the agent's."""

CATEGORY_OF_PACK = {
    "persistence": "persistence",
    "network": "network",
    "privilege": "privilege",
    "compliance": "compliance",
    "execution": "execution",
    "inventory": "inventory",
    "evasion": "evasion",
    "containers": "containers",
}

LARGE_RESULT_NOTE = (
    "Lista o inventário inteiro: em servidores grandes o resultado pode passar de 128 KiB por host. O agente então "
    "manda só as primeiras linhas que cabem (aparece como resultado parcial; agentes antigos descartam tudo). "
    "Acrescente WHERE ou LIMIT para reduzir o resultado."
)

PACK_META: dict[str, dict] = {
    # --- the 14 queries the agent rewrote and renamed (segark-edr-agent docs/MIGRATION.md §3; former ids
    # schedule/* and *_query_enabled_linux/*, edr_with*_deb_package_install_times/*). Their pack descriptions are
    # already in pt-BR, so only the title (and the large-result note) is added here.
    "linux/net_arp_neighbors": {"title": "Vizinhos de rede (cache ARP)"},
    "linux/persist_browser_extensions": {
        "title": "Extensões de navegador dos usuários locais",
        "notes": "Lê os diretórios home; com ProtectHome=true do agentd costuma voltar vazia em produção.",
    },
    "linux/inv_deb_packages": {"title": "Pacotes Debian instalados", "large": True},
    "linux/comp_disk_encryption_status": {"title": "Criptografia de disco"},
    "linux/net_tcp_listeners_non_loopback": {"title": "Serviços TCP expostos fora do loopback"},
    "linux/net_interface_addresses": {"title": "Endereços IP das interfaces"},
    "linux/net_process_remote_connections": {"title": "Conexões remotas por processo", "large": True},
    "linux/inv_rpm_packages": {"title": "Pacotes RPM instalados", "large": True},
    "linux/priv_local_accounts": {"title": "Contas de usuário locais"},
    "linux/priv_authentication_events": {"title": "Eventos de autenticação (syslog/journal)", "large": True},
    "linux/inv_packages_with_install_time": {"title": "Pacotes instalados com data de instalação", "large": True},
    "linux/inv_packages_without_install_time": {"title": "Pacotes instalados (deb e rpm)", "large": True},
    "linux/exec_process_start_events": {"title": "Execuções de processos (eventos do sensor)", "large": True},
    "linux/priv_login_session_events": {"title": "Sessões de usuário (logins)"},
    # --- persistence
    "linux/persist_cron_jobs_inventory": {"title": "Agendamentos cron, anacron e at"},
    "linux/persist_cron_suspicious_commands": {"title": "Cron com comandos suspeitos"},
    "linux/persist_cron_files_insecure_permissions": {"title": "Arquivos de cron com permissão insegura"},
    "linux/persist_at_jobs": {"title": "Jobs 'at' pendentes"},
    "linux/persist_systemd_timers_inventory": {"title": "Timers do systemd"},
    "linux/persist_systemd_timers_unusual_exec": {"title": "Timers do systemd com execução incomum"},
    "linux/persist_systemd_services_unusual_exec": {"title": "Serviços systemd com execução incomum"},
    "linux/persist_systemd_dropin_exec_overrides": {"title": "Drop-ins do systemd que trocam o Exec"},
    "linux/persist_systemd_user_scope_units": {"title": "Serviços systemd de usuário"},
    "linux/persist_boot_scripts": {"title": "Scripts de boot (rc.local, init.d, motd)"},
    "linux/persist_shell_startup_files": {"title": "Arquivos de inicialização de shell"},
    "linux/persist_startup_files_suspicious_content": {"title": "Arquivos de persistência com conteúdo suspeito"},
    "linux/persist_ld_so_preload_entries": {"title": "Entradas em /etc/ld.so.preload"},
    "linux/persist_ld_so_conf_unusual_dirs": {"title": "Diretórios incomuns no ld.so.conf"},
    "linux/persist_authorized_keys_inventory": {"title": "Chaves SSH autorizadas"},
    "linux/persist_authorized_keys_forced_options": {"title": "Chaves SSH autorizadas com opções forçadas"},
    "linux/persist_authorized_keys_privileged_accounts": {"title": "Chaves SSH autorizadas em contas privilegiadas"},
    "linux/persist_sudoers_d_dropins": {"title": "Regras em /etc/sudoers.d"},
    "linux/persist_kernel_modules_loaded": {"title": "Módulos de kernel carregados"},
    "linux/persist_modprobe_config_files": {"title": "Configuração do modprobe"},
    "linux/persist_udev_rules_files": {"title": "Regras udev"},
    "linux/persist_pam_config_files": {"title": "Configuração do PAM"},
    "linux/persist_pam_module_binaries": {"title": "Hash dos módulos PAM"},
    "linux/persist_xdg_autostart_entries": {"title": "Autostart XDG"},
    "linux/persist_package_hooks_and_repos": {"title": "Hooks e repositórios de pacotes"},
    "linux/persist_python_startup_hooks": {"title": "Hooks de inicialização do Python (.pth, sitecustomize)"},
    "linux/persist_boot_hooks": {"title": "Hooks de boot (GRUB, geradores, rede)"},
    # --- execution
    "linux/exec_deleted_binary_processes": {"title": "Processos com binário apagado do disco"},
    "linux/exec_memfd_executable_processes": {"title": "Processos executando da memória (memfd)"},
    "linux/exec_run_from_temp_dirs": {"title": "Processos executando de diretórios temporários"},
    "linux/exec_kernel_thread_masquerade": {"title": "Processos disfarçados de thread do kernel"},
    "linux/exec_shell_spawned_by_network_service": {"title": "Shell iniciado por serviço de rede (web shell)"},
    "linux/exec_interactive_shell_without_tty": {"title": "Shell interativo sem terminal (reverse shell)"},
    "linux/exec_interpreter_inline_code": {"title": "Interpretadores com código inline"},
    "linux/exec_reverse_shell_command_lines": {"title": "Linhas de comando de reverse shell"},
    "linux/exec_download_decode_execute": {"title": "Download e execução (curl | sh, base64)"},
    "linux/exec_cryptominer_indicators": {"title": "Mineradores de criptomoeda"},
    "linux/exec_root_process_unusual_path": {"title": "Processos root fora dos caminhos padrão"},
    # --- network
    "linux/net_listening_ports_inventory": {"title": "Inventário de portas em escuta"},
    "linux/net_listening_nonstandard_ports": {"title": "Portas em escuta não padrão"},
    "linux/net_exposed_sensitive_services": {"title": "Serviços sensíveis expostos na rede"},
    "linux/net_established_external_connections": {"title": "Conexões estabelecidas com endereços externos"},
    "linux/net_established_unusual_remote_ports": {"title": "Conexões para portas remotas incomuns"},
    "linux/net_sockets_from_shells_and_tools": {"title": "Sockets abertos por shells e ferramentas de rede"},
    "linux/net_sockets_from_temp_or_deleted_binaries": {"title": "Sockets de binários temporários ou apagados"},
    "linux/net_tor_irc_proxy_ports": {"title": "Conexões para portas de Tor, IRC e proxy"},
    "linux/net_dns_resolver_changes": {"title": "Resolvedores DNS configurados"},
    "linux/net_hosts_file_entries": {"title": "Entradas de /etc/hosts"},
    "linux/net_arp_duplicate_mac": {"title": "MAC duplicado no cache ARP (ARP spoofing)"},
    "linux/net_gateway_arp_binding": {"title": "MAC do gateway padrão"},
    "linux/net_promiscuous_and_tunnel_interfaces": {"title": "Interfaces promíscuas e de túnel"},
    "linux/net_default_and_host_routes": {"title": "Rotas padrão e rotas de host"},
    # --- privilege and accounts
    "linux/priv_uid0_extra_accounts": {"title": "Contas com UID 0 além do root"},
    "linux/priv_unexpected_login_accounts": {"title": "Contas de sistema com shell de login"},
    "linux/priv_empty_or_weak_password_hashes": {"title": "Senhas vazias ou com hash fraco"},
    "linux/priv_sudo_nopasswd_or_unrestricted": {"title": "sudo com NOPASSWD ou ALL"},
    "linux/priv_privileged_group_members": {"title": "Membros de grupos privilegiados"},
    "linux/priv_suid_sgid_binaries": {"title": "Binários SUID/SGID"},
    "linux/priv_suid_sgid_risky_binaries": {"title": "Binários SUID/SGID arriscados"},
    "linux/priv_file_capabilities": {"title": "Binários com capabilities de arquivo"},
    "linux/priv_unprivileged_processes_with_capabilities": {"title": "Processos não-root com capabilities"},
    "linux/priv_ssh_key_exposure": {"title": "Chaves SSH expostas"},
    "linux/priv_remote_login_history": {"title": "Histórico de logins remotos"},
    "linux/priv_remote_login_history_full": {"title": "Histórico completo de logins remotos (diário)"},
    # --- evasion
    "linux/evasion_history_files_nullified": {"title": "Históricos de shell zerados ou em /dev/null"},
    "linux/evasion_history_logging_disabled": {"title": "Histórico de shell desativado"},
    "linux/evasion_ld_preload_in_process_environment": {"title": "LD_PRELOAD no ambiente de processos"},
    "linux/evasion_hidden_kernel_modules": {"title": "Módulos de kernel ocultos"},
    "linux/evasion_kernel_taint_forced_or_unsigned": {"title": "Kernel marcado por módulo forçado ou sem assinatura"},
    "linux/evasion_log_tampering_signals": {"title": "Sinais de adulteração de logs"},
    "linux/evasion_hidden_or_executable_files_in_temp_dirs": {
        "title": "Arquivos ocultos ou executáveis em diretórios temporários"
    },
    "linux/evasion_proc_pid_bind_mounts": {"title": "Montagens sobre /proc/<pid> (processo oculto)"},
    # --- inventory
    "linux/inv_os_kernel_identity": {"title": "Sistema operacional e kernel"},
    "linux/inv_hardware_summary": {"title": "Resumo de hardware"},
    "linux/inv_block_devices": {"title": "Discos e partições"},
    "linux/inv_mount_changes": {"title": "Pontos de montagem"},
    "linux/inv_usb_and_pci_devices": {"title": "Dispositivos USB e PCI"},
    "linux/inv_critical_binary_hashes": {"title": "Hash de binários críticos"},
    "linux/inv_recently_installed_packages": {"title": "Pacotes instalados nos últimos 7 dias"},
    # --- governança de IA (agente feat/governanca-ia-3a): descrições do pacote já em pt-BR. As duas consultas que
    # leem com ``consumer = 'pack'`` têm versão própria da console (WINDOWED): rodar a do pacote consumiria o cursor do
    # pacote agendado.
    "linux/inv_ai_asset_changes": {"title": "Mudanças nos ativos de IA (MCP, instruções, modelos)"},
    "linux/exec_ai_tool_calls": {"title": "Chamadas de ferramenta de IA decididas pela governança"},
    "linux/net_ai_attribution": {"title": "Destinos de rede das instâncias de IA"},
    "linux/inv_ai_governance_coverage": {"title": "Cobertura da governança de IA (mediado ou sem mediação)"},
    "linux/inv_ai_inventory_health": {"title": "Fontes incompletas do inventário de IA"},
    # --- compliance
    "linux/comp_sshd_auth_policy": {"title": "sshd: política de autenticação"},
    "linux/comp_sshd_dangerous_options": {"title": "sshd: opções perigosas"},
    "linux/comp_sshd_weak_crypto": {"title": "sshd: criptografia fraca"},
    "linux/comp_sshd_effective_config": {"title": "sshd: configuração efetiva"},
    "linux/comp_sensitive_file_permissions": {"title": "Permissões de arquivos sensíveis"},
    "linux/comp_mandatory_access_control": {"title": "SELinux e AppArmor"},
    "linux/comp_password_aging_policy": {"title": "Senhas que nunca expiram"},
    "linux/comp_sysctl_hardening_gaps": {"title": "Lacunas de hardening do kernel (sysctl)"},
    "linux/comp_kernel_boot_and_handler_tampering": {"title": "Parâmetros de boot e handlers do kernel adulterados"},
    "linux/comp_tmp_mounts_without_noexec": {"title": "Diretórios temporários sem noexec"},
    "linux/comp_logging_and_audit_daemons": {"title": "Daemons de log e auditoria ausentes"},
    "linux/comp_shell_history_exposure": {"title": "Históricos de shell legíveis por todos"},
    # --- containers
    "linux/cont_runtime_sockets_exposure": {"title": "Sockets de runtimes de container expostos"},
    "linux/cont_runtime_api_ports_listening": {"title": "APIs de container e Kubernetes expostas"},
    "linux/cont_container_inventory": {"title": "Containers em execução"},
    "linux/cont_namespace_divergent_processes": {"title": "Processos fora dos namespaces do host"},
    "linux/cont_weak_isolation_and_host_namespaces": {"title": "Containers com isolamento fraco"},
}


# The agent's pack queries that read an event table (EventStore) with no time window and no LIMIT. Run from the
# console on a busy host (a Docker host fires runc and health checks every few seconds) they read the whole store and
# end in the agent's SQL budget ("orçamento de recursos excedido", livediscover.classify -> too_expensive). The console
# runs its own version instead: the same columns, the newest rows of a window the analyst chooses (``$$hours$$``),
# bounded before any JOIN. The agent's scheduled pack is unchanged (it reads only what is new since its last run).
WINDOW_HOURS = {
    "name": "hours",
    "label": "Janela (horas)",
    "type": "integer",
    "required": True,
    "default": "1",
    "description": "Quantas horas para trás olhar no histórico do agente (os eventos mais novos primeiro).",
}
WINDOWED: dict[str, dict] = {
    # Sem ``WHERE consumer = '...'``: prévia das últimas linhas, não grava (committed = 0) nem consome o cursor do pacote.
    "linux/exec_ai_tool_calls": {
        "sql": """
SELECT seq, call_id, at, channel, client, client_version, session, instance, uid, server, server_version, tool,
       tool_identity, action, decision, effective, reason, rule_id, policy_rev, pending_id, approval_id,
       forward_state, result, contingency, arg_keys, arg_bytes, latency_ms
FROM ai_tool_calls
WHERE at >= unixepoch() - $$hours$$ * 3600
ORDER BY seq DESC
LIMIT 300
""",
        "variables": [{**WINDOW_HOURS, "default": "24"}],
        "description": (
            "Chamadas de ferramenta decididas pelo broker da governança ativa (gancho e gateway MCP) na janela "
            "escolhida, as mais novas primeiro, até 300: decisão, motivo, regra, aprovação de uso único e desfecho do "
            "encaminhamento. Só identificadores opacos e nomes de chaves, nunca argumentos. Prévia: não consome o "
            "registro do pacote agendado."
        ),
    },
    "linux/inv_ai_asset_changes": {
        "sql": """
SELECT scan_id, change, asset_id, asset_type, client, name, path, scope, uid, user, risk, fingerprint,
       previous_fingerprint, first_seen, last_seen, source, source_status
FROM ai_asset_changes
WHERE last_seen >= unixepoch() - $$hours$$ * 3600
LIMIT 500
""",
        "variables": [{**WINDOW_HOURS, "default": "168"}],
        "description": (
            "Ativos de IA (servidores MCP, instruções e skills, modelos) adicionados, mudados ou removidos na janela "
            "escolhida, já reconciliados no agente; remoção só após duas varreduras completas da fonte. Prévia: não "
            "consome as mudanças do pacote agendado."
        ),
    },
    "linux/exec_process_start_events": {
        "sql": """
SELECT ev.time, ev.pid, ev.parent, ev.process_guid, ev.parent_guid, ev.path, par.path AS parent_path,
       SUBSTR(ev.cmdline, 1, 384) AS cmdline, ev.cwd,
       ev.uid, acct.username, ev.gid, grp.groupname, ev.euid, ev.egid
FROM (
  SELECT * FROM process_events
  WHERE time >= unixepoch() - $$hours$$ * 3600
  ORDER BY time DESC
  LIMIT 250
) AS ev
LEFT JOIN (
  SELECT process_guid, path FROM process_events
  WHERE process_guid <> '' AND time >= unixepoch() - ($$hours$$ + 24) * 3600
) AS par ON ev.parent_guid <> '' AND par.process_guid = ev.parent_guid
LEFT JOIN users AS acct ON acct.uid = ev.uid
LEFT JOIN groups AS grp ON grp.gid = ev.gid
ORDER BY ev.time DESC
""",
        "variables": [WINDOW_HOURS],
        "description": (
            "Processos iniciados na janela escolhida (eventos de exec do sensor eBPF), os mais novos primeiro, até "
            "250: identidade do processo e do pai, conta e grupo e linha de comando truncada. O SHA-256 dos "
            "binários fica na consulta de hash de arquivos (calcular o hash de cada execução estoura o orçamento "
            "do agente num host movimentado)."
        ),
    },
    "linux/priv_login_session_events": {
        "sql": """
SELECT time, type, uid, pid, terminal, address, path, SUBSTR(message, 1, 256) AS message
FROM user_events
WHERE IFNULL(terminal, '') NOT LIKE 'cron%'
  AND pid <> 1
  AND time >= unixepoch() - $$hours$$ * 3600
ORDER BY time DESC
LIMIT 300
""",
        "variables": [{**WINDOW_HOURS, "default": "24"}],
        "description": (
            "Eventos de sessão de usuário (utmp/wtmp e autenticação: login, logout, boot) na janela escolhida, sem as "
            "sessões do agendador, os mais novos primeiro, até 300, com a mensagem truncada em 256 caracteres. "
            "Depende do EventStore (log_sources)."
        ),
    },
}

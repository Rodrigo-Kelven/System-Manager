#!/usr/bin/env bash
# Regressão dos bugs corrigidos na auditoria. Não precisa de root nem de rede:
# apt-get é substituído por função stub. Uso: bash tests/selftest.sh
set -uo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DIR/security_audit.sh"
T=$(mktemp -d); SA_AUDIT_DIR="$T/log"; SA_LOG_FILE="$T/log/audit.log"; SA_CACHE_DIR="$T/cache"
_SA_LOG_READY=0; SA_PKG=apt
fail=0
ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1 (obtido: '$2')"; fail=1; }
eq()  { [ "$2" = "$3" ] && ok "$1" || bad "$1" "$2"; }

# 1. CVSS: vetor -> nota (antes: grep extraía "3.1" do prefixo CVSS:3.1)
eq "cvss critico 9.8" "$(_sa_cvss_score 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')" "9.8"
eq "cvss medio 5.3"   "$(_sa_cvss_score 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L')" "5.3"
eq "rotulo CRITICAL"  "$(_sa_sev_label 9.8)" "CRITICAL"
eq "rotulo HIGH"      "$(_sa_sev_label 7.5)" "HIGH"

# 2. Nome de pacote exato (sem regex)
SA_INSTALLED=([python3.11]=1.0)
_sa_is_installed python3.11 && ok "python3.11 instalado" || bad "python3.11" no
_sa_is_installed python3X11 && bad "python3X11 não pode casar" yes || ok "python3X11 não casa"

# 3. Simulação com erro NÃO pode virar "sem conflito"
apt-get() { echo "E: Unable to correct problems, you have held broken packages."; return 100; }
apt-cache() { :; }
out=$(sa_analyze_stability foo 1.0)
eq "conflito detectado quando apt -s falha" "$(cut -d'|' -f3 <<<"$out")" "CONFLICT_DETECTED"

# 4. Dry-run: ciclo de verificação não pode instalar nada
SA_TMP_DIR="$T/tmp"; mkdir -p "$SA_TMP_DIR"; : > "$T/installs"
apt-get() { if [ "${1:-}" = "install" ]; then echo x >> "$T/installs"; else echo "Inst bash [1] (2 Ubuntu-security)"; fi; }
sa_recursive_cycle true
eq "dry-run não instala" "$(wc -l < "$T/installs")" "0"

# 5. Sem progresso: para (não repete até o máximo) e não acumula
sa_recursive_cycle false
eq "ciclo para sem progresso" "$(cat "$SA_TMP_DIR/recursive_status.txt")" "stalled:1"
eq "instalou 1 vez só" "$(wc -l < "$T/installs")" "1"

# 6. Propagação do --dry-run no system_manager
grep -q 'run_security_audit "\$DRY_RUN" true' "$DIR/system_manager.sh" \
    && ok "--dry-run --security-fix propaga DRY_RUN" || bad "propagação DRY_RUN" no

rm -rf "$T"
exit $fail

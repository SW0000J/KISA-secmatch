"""Linux 관제 노드에서 관리자가 실행할 스크립트를 만든다.

도구는 시스템을 직접 바꾸지 않는다. 만든 스크립트를 사람이 읽고 ``sudo sh``로 실행한다.
스크립트는 다시 실행해도 같은 결과가 되게 만든다. 넣는 값(VM 이름, 주소, 공개키, 계정
이름)은 모두 미리 검사한 것이고, 그래도 셸 따옴표로 감싼다.
"""

import shlex
from collections.abc import Sequence

from kisa_secmatch.notify.config import MARKER
from kisa_secmatch.upload import FILE, INBOX, LINUX_BASE, PREFIX, Machine, probe_address

KEYS = "/etc/ssh/kisa-upload"
DROPIN = "/etc/ssh/sshd_config.d/00-kisa-upload.conf"
# 파일을 쓰고, 이름을 바꾸고, 그 밖에 클라이언트가 접속할 때 묻는 것만 허용한다. 목록
# 보기, 읽기, 지우기, 링크 만들기, 시각 바꾸기는 막는다.
REQUESTS = "open,close,write,stat,realpath,posix-rename,limits,fsync"
MATCH = f"""Match Group kisa-upload
    AuthenticationMethods publickey
    PasswordAuthentication no
    AuthorizedKeysFile {KEYS}/%u
    ChrootDirectory {LINUX_BASE}/%u
    ForceCommand internal-sftp -d /{INBOX} -u 0027 -p {REQUESTS}
    DisableForwarding yes
    PermitTTY no
    PermitTunnel no
    MaxAuthTries 2"""

_HEAD = f"""#!/bin/sh
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
BASE={LINUX_BASE}
KEYS={KEYS}
if [ "$(id -u)" -ne 0 ]; then
  echo 'Run as root: sudo sh FILE' >&2
  exit 1
fi
SSHD=$(command -v sshd || true)
if [ -z "$SSHD" ]; then
  echo 'OpenSSH server is not installed. Install openssh-server first.' >&2
  exit 1
fi
# sshd -t는 이 폴더가 없으면 실패한다(Ubuntu에서 sshd가 아직 뜨지 않았을 때).
if [ -f /etc/debian_version ] && [ ! -d /run/sshd ]; then
  mkdir -p -m 0755 /run/sshd
fi
"""

_RELOAD = """# sshd에 새 설정을 읽힌다. 이미 열린 관리용 접속은 끊기지 않는다.
reloaded=
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  for unit in ssh.service sshd.service; do
    if systemctl cat "$unit" >/dev/null 2>&1; then
      systemctl try-reload-or-restart "$unit"
      reloaded=1
      break
    fi
  done
fi
if [ -z "$reloaded" ]; then
  for pidfile in /run/sshd.pid /var/run/sshd.pid; do
    if [ -s "$pidfile" ]; then
      kill -HUP "$(cat "$pidfile")"
      reloaded=1
      break
    fi
  done
fi
if [ -z "$reloaded" ]; then
  echo 'Reload sshd yourself so that it reads the new settings.' >&2
fi
"""


def server_script(operator: str) -> str:
    """관제 노드 준비: 그룹, 폴더, sshd 설정. 처음 한 번 실행한다."""
    join = ""
    if operator and operator != "root":
        join = f"""
# 점검을 돌릴 계정이 올라온 파일을 읽게 한다. 다시 로그인해야 적용된다.
OPERATOR={shlex.quote(operator)}
if id "$OPERATOR" >/dev/null 2>&1; then
  usermod -a -G kisa-read "$OPERATOR"
else
  echo "Account $OPERATOR does not exist. Add the account that runs the check to the kisa-read group." >&2
fi
"""
    return f"""{_HEAD.replace("#!/bin/sh", _banner("관제 노드 준비 (처음 한 번, 다시 실행해도 됨)"), 1)}
getent group kisa-upload >/dev/null || groupadd --system kisa-upload
getent group kisa-read >/dev/null || groupadd --system kisa-read
{join}
# OpenSSH는 가둘 폴더의 모든 단계가 root 소유이고 다른 사용자가 쓸 수 없기를 요구한다.
install -d -o root -g root -m 0755 "$BASE" "$KEYS"
# sshd는 올리는 크기를 제한하지 못한다. VM 하나가 루트 파일시스템을 채우지 못하게 한다.
if [ "$(stat -c %d "$BASE")" = "$(stat -c %d /)" ]; then
  echo "Note: $BASE is on the root filesystem. Put it on its own filesystem or set disk quotas for the upload accounts." >&2
fi

CONFIG=/etc/ssh/sshd_config
DROPIN={DROPIN}
BLOCK={shlex.quote(MATCH)}
backup=$(mktemp)
cp -p "$CONFIG" "$backup"
dropin_backup=
if [ -f "$DROPIN" ]; then
  dropin_backup=$(mktemp)
  cp -p "$DROPIN" "$dropin_backup"
fi
restore() {{
  cp -p "$backup" "$CONFIG"
  if [ -n "$dropin_backup" ]; then cp -p "$dropin_backup" "$DROPIN"; else rm -f "$DROPIN"; fi
}}
# 권한과 소유자를 그대로 둔 채 새 내용으로 바꾼다. 이전에 끝에 붙인 블록은 지운다.
cp -p "$CONFIG" "$CONFIG.kisa-new"
sed '/^# kisa-secmatch begin$/,/^# kisa-secmatch end$/d' "$CONFIG" >"$CONFIG.kisa-new"
if grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/\\*\\.conf' "$CONFIG"; then
  # 포함한 파일의 Match는 그 파일 끝에서 닫히므로 원래 설정에 영향을 주지 않는다.
  # 이름을 00-으로 시작해 다른 파일의 Match보다 먼저 적용되게 한다.
  printf '# kisa-secmatch upload accounts (kisa-secmatch upload server)\\n%s\\n' "$BLOCK" >"$DROPIN.kisa-new"
  chmod 0644 "$DROPIN.kisa-new"
  mv -f "$DROPIN.kisa-new" "$DROPIN"
else
  # Include가 없는 설정(Rocky 8 등)은 맨 끝에 붙인다.
  rm -f "$DROPIN"
  printf '# kisa-secmatch begin\\n%s\\n# kisa-secmatch end\\n' "$BLOCK" >>"$CONFIG.kisa-new"
fi
mv -f "$CONFIG.kisa-new" "$CONFIG"
if ! "$SSHD" -t; then
  restore
  echo 'sshd rejected the new settings. Restored the previous settings.' >&2
  exit 1
fi
# SFTP 요청은 Subsystem 설정이 있어야 받는다.
if ! "$SSHD" -T 2>/dev/null | grep -qi '^subsystem sftp'; then
  restore
  echo 'sshd has no "Subsystem sftp" line. Add one (e.g. Subsystem sftp internal-sftp) and run again.' >&2
  exit 1
fi
rm -f "$backup" "$dropin_backup"
{_RELOAD}
echo 'The control node is ready.'
echo 'Next: kisa-secmatch upload hostkey --host THIS_NODE_IP'
"""


def add_script(machines: Sequence[Machine]) -> str:
    """업로드 계정 등록. 이미 있는 계정은 키, 주소, 권한만 다시 맞춘다."""
    calls = "\n".join(
        f"add {m.name} {shlex.quote(m.address)} {shlex.quote(m.key)} "
        f"{shlex.quote(probe_address(m.address))}"
        for m in machines
    )
    names = ", ".join(machine.name for machine in machines)
    return f"""{_HEAD.replace("#!/bin/sh", _banner(f"업로드 계정 등록: {names}"), 1)}
if ! getent group kisa-upload >/dev/null || ! getent group kisa-read >/dev/null || [ ! -d "$BASE" ]; then
  echo 'Prepare the control node first: kisa-secmatch upload server' >&2
  exit 1
fi
NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
{_OURS}
add() {{
  name=$1
  address=$2
  key=$3
  probe=$4
  user={PREFIX}$name
  if getent passwd "$user" >/dev/null; then
    ours "$user"
  else
    useradd --system --gid kisa-upload --no-create-home --home-dir /nonexistent \\
      --shell "$NOLOGIN" --comment "kisa-secmatch upload $name" "$user"
  fi
  # 비밀번호 로그인만 막는다. 잠그면(!) 설정에 따라 공개키 로그인까지 막힌다.
  usermod --password '*' "$user"
  # 비밀번호 사용 기간이 끝나면 공개키 로그인도 끊긴다(PASS_MAX_DAYS 90 등).
  chage --maxdays -1 --inactive -1 --expiredate -1 "$user"
  install -d -o root -g root -m 0755 "$BASE/$user"
  # 새 파일의 그룹이 kisa-read가 되게 setgid를 둔다.
  install -d -o "$user" -g kisa-read -m 2750 "$BASE/$user/{INBOX}"
  # 다른 설정 때문에 가둠이나 SFTP 전용이 빠지지 않았는지 확인한다. 확인한 뒤에
  # 공개키를 두므로, 확인에 실패하면 이 계정으로는 로그인할 수 없다.
  effective=$("$SSHD" -T -C "user=$user,host=$probe,addr=$probe")
  for expected in "chrootdirectory $BASE/%u" "authorizedkeysfile $KEYS/%u" 'forcecommand internal-sftp'; do
    if ! printf '%s\\n' "$effective" | grep -qF -- "$expected"; then
      echo "sshd does not apply the upload settings to $user ($expected). Check other Match blocks in sshd_config." >&2
      exit 1
    fi
  done
  if printf '%s\\n' "$effective" | grep -Eq '^(allowusers|allowgroups|denyusers|denygroups) '; then
    echo "Check that AllowUsers/AllowGroups/DenyUsers/DenyGroups let $user log in:" >&2
    printf '%s\\n' "$effective" | grep -E '^(allowusers|allowgroups|denyusers|denygroups) ' >&2
  fi
  temporary=$(mktemp "$KEYS/.$user.XXXXXX")
  printf 'restrict,from="%s" %s kisa-secmatch %s\\n' "$address" "$key" "$name" >"$temporary"
  chmod 0644 "$temporary"
  mv -f "$temporary" "$KEYS/$user"
  echo "Registered $name ($address)"
}}

{calls}
echo 'Done. The VMs send within an hour (or now with --now on the VM).'
echo 'Check: kisa-secmatch upload list'
"""


def remove_script(names: Sequence[str]) -> str:
    """업로드 계정 삭제. 폴더는 지우지 않고 보관 폴더로 옮긴다."""
    calls = "\n".join(f"remove {name}" for name in names)
    return f"""{_HEAD.replace("#!/bin/sh", _banner(f"업로드 계정 삭제: {', '.join(names)}"), 1)}
{_OURS}
remove() {{
  user={PREFIX}$1
  if getent passwd "$user" >/dev/null; then
    ours "$user"
    rm -f "$KEYS/$user"
    pkill -KILL -u "$user" 2>/dev/null || true
    userdel "$user"
  fi
  rm -f "$KEYS/$user"
  # 점검은 kisa-로 시작하는 폴더만 보므로 removed 아래로 옮기면 더는 점검하지 않는다.
  if [ -d "$BASE/$user" ]; then
    install -d -o root -g root -m 0700 "$BASE/removed"
    target="$BASE/removed/$user-$(date +%Y%m%d%H%M%S)"
    mv "$BASE/$user" "$target"
    chown -R root:root "$target"
  fi
  echo "Removed $1"
}}

{calls}
"""


_OURS = """
# 이 도구가 만든 계정만 다룬다. 같은 이름의 다른 계정(kisa-admin 등)을 바꾸거나 지우지
# 않는다. VM 이름은 VM이 정해 보내는 값이다.
ours() {
  if [ "$(id -gn "$1")" != kisa-upload ] ||
    ! getent passwd "$1" | cut -d: -f5 | grep -q '^kisa-secmatch upload '; then
    echo "$1 exists but was not made by kisa-secmatch. Use another VM name." >&2
    exit 1
  fi
}
"""


def _banner(title: str) -> str:
    return f"""#!/bin/sh
# kisa-secmatch: {title} (Linux 관제 노드)
# VM 이름과 내부 주소가 들어 있으니 저장소에 올리지 마세요 ({MARKER})
# 내용을 확인한 뒤 관리자 권한으로 실행하세요: sudo sh 이파일
# VM이 올린 파일: {LINUX_BASE}/{PREFIX}이름/{INBOX}/{FILE}"""

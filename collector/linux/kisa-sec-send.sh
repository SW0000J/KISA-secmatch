#!/bin/sh
# 이 서버의 설치 목록을 수집해 관제 노드에 SFTP로 올린다. root 권한이 필요 없다.
#
# 처음 한 번 (관제 노드의 kisa-secmatch upload hostkey가 보여 주는 명령):
#   sh kisa-sec-send.sh --setup 관제노드IP --host-key "ssh-ed25519 AAAA..."
# 그 뒤에는 예약 실행이 10분마다 이 스크립트를 부른다. 한국 시각 08:00부터
# 하루에 한 번 보내고, 실패하면 그날 성공할 때까지 다시 보낸다.
#
#   --now        시각과 관계없이 지금 보냄
#   --status     설정, 등록할 줄, 최근 기록을 보여 줌
#   --uninstall  예약 실행과 키, 설정, 기록을 지움
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

# kisa-sec-collect.sh, pyproject.toml과 같은 값이다.
VERSION=0.1.0
EXIT_CONFIG=2
EXIT_COLLECT=3
EXIT_CONNECT=4
EXIT_AUTH=5
EXIT_REFUSED=6
START_HOUR=8
# 예약 실행이 10분마다 도므로 조금 일찍 잡아 다음 실행에 걸리게 한다.
RETRY_SOON=540
RETRY_LATER=3540
LOG_LINES=500
REMOTE=kisa-sec-inventory.tsv
ALIAS=kisa-control
MARK='# kisa-sec-send'
# 타이머 파일의 RandomizedDelaySec은 systemd 229부터 있다. CentOS 7(219)처럼 그보다
# 오래된 systemd에서는 시험할 수 없는 타이머 대신 cron을 쓴다.
TIMER_SYSTEMD=229
newline='
'

say() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die() {
  code=$1
  shift
  warn "$*"
  exit "$code"
}

usage() {
  warn 'Usage:'
  warn '  sh kisa-sec-send.sh --setup CONTROL_IP --host-key "TYPE KEY" [--port 22] [--name NAME] [--schedule auto|systemd|cron|none] [--new-key]'
  warn '  sh kisa-sec-send.sh [--now | --status | --uninstall]'
  exit "${1:-$EXIT_CONFIG}"
}

# 줄바꿈이 없고 정규식에 맞는지 본다.
fits() {
  case $2 in *"$newline"*) return 1 ;; esac
  printf '%s\n' "$2" | grep -Eqx -- "$1"
}

check_name() {
  fits '[a-z][a-z0-9-]{0,14}' "$1" || return 1
  # 관제 노드의 그룹 이름(kisa-read, kisa-upload)과 겹친다.
  case $1 in read | upload) return 1 ;; esac
}

check_host() {
  # 이름을 쓰면 IPv4와 IPv6 경로가 섞여 관제 노드의 주소 제한(from=)과 어긋날 수 있다.
  fits '[0-9A-Fa-f:.]{2,45}' "$1" || return 1
  case $1 in *.* | *:*) return 0 ;; esac
  return 1
}

check_port() {
  fits '[0-9]{1,5}' "$1" && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

check_host_key() {
  fits '(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{40,1000}={0,3}' "$1"
}

[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die "$EXIT_CONFIG" 'HOME is not set.'
case $HOME in
  /*) ;;
  *) die "$EXIT_CONFIG" 'HOME must be an absolute path.' ;;
esac
# 경로를 ssh 설정과 sftp 명령 파일에 따옴표로 넣는다.
case $HOME in *\"* | *\\* | *"$newline"*)
  die "$EXIT_CONFIG" 'HOME contains a quote, backslash, or line break.' ;;
esac
config=$HOME/.config/kisa-secmatch
state=$HOME/.local/state/kisa-secmatch
share=$HOME/.local/share/kisa-secmatch
units=$HOME/.config/systemd/user
here=$(cd -- "$(dirname -- "$0")" && pwd)
collector=$here/kisa-sec-collect.sh
work=

cleanup() {
  if [ -n "$work" ]; then rm -rf -- "$work"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

now_epoch() {
  # 시험에서만 시각을 정한다. 보낼지 정하는 데만 쓴다.
  value=${KISA_SECMATCH_TEST_NOW:-$(date +%s)}
  fits '[0-9]{1,12}' "$value" || die "$EXIT_CONFIG" 'Bad test time.'
  printf '%s\n' "$value"
}

# 시간대 자료가 없는 서버에서도 한국 시각을 구한다.
kst() {
  TZ=KST-9 date -d "@$1" "$2"
}

# 파일을 다른 이름으로 쓴 뒤 바꿔 반쪽 파일이 남지 않게 한다.
write_file() {
  temporary=$(mktemp "$1.XXXXXX")
  printf '%s\n' "$2" >"$temporary"
  mv -f -- "$temporary" "$1"
}

read_conf() {
  [ -f "$config/send.conf" ] || die "$EXIT_CONFIG" "Not set up. Run: sh kisa-sec-send.sh --setup CONTROL_IP --host-key \"TYPE KEY\""
  host=
  port=
  name=
  # 설정 파일을 실행하지 않고 키=값으로만 읽는다.
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      '' | '#'*) ;;
      host=*) host=${line#host=} ;;
      port=*) port=${line#port=} ;;
      name=*) name=${line#name=} ;;
      *) die "$EXIT_CONFIG" "Unknown line in $config/send.conf" ;;
    esac
  done <"$config/send.conf"
  check_host "$host" || die "$EXIT_CONFIG" "Bad host in $config/send.conf"
  check_port "$port" || die "$EXIT_CONFIG" "Bad port in $config/send.conf"
  check_name "$name" || die "$EXIT_CONFIG" "Bad name in $config/send.conf"
  for file in upload_key known_hosts; do
    [ -f "$config/$file" ] || die "$EXIT_CONFIG" "Missing $config/$file. Run --setup again."
  done
  # 다른 사용자가 읽을 수 있는 키는 ssh도 거부한다. 원인을 먼저 알린다.
  case $(stat -c '%u %a' "$config/upload_key") in
    "$(id -u) 600" | "$(id -u) 400") ;;
    *) die "$EXIT_CONFIG" "$config/upload_key must be owned by you with mode 600." ;;
  esac
}

# ssh-rsa는 SHA-1 서명이라 최신 서버가 거부한다. RSA 키는 SHA-2 서명으로 받는다.
host_key_algorithms() {
  case $(cut -d ' ' -f 2 "$config/known_hosts") in
    ssh-rsa) echo rsa-sha2-512,rsa-sha2-256 ;;
    *) cut -d ' ' -f 2 "$config/known_hosts" ;;
  esac
}

ssh_config() {
  cat <<EOF
Host $ALIAS
  HostName $host
  Port $port
  User kisa-$name
  IdentityFile "$config/upload_key"
  IdentitiesOnly yes
  IdentityAgent none
  BatchMode yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PubkeyAuthentication yes
  StrictHostKeyChecking yes
  UserKnownHostsFile "$config/known_hosts"
  GlobalKnownHostsFile "$config/known_hosts"
  HostKeyAlias $ALIAS
  HostKeyAlgorithms $(host_key_algorithms)
  CheckHostIP no
  UpdateHostKeys no
  ForwardAgent no
  ForwardX11 no
  ClearAllForwardings yes
  ConnectTimeout 20
  ServerAliveInterval 15
  ServerAliveCountMax 2
  LogLevel ERROR
EOF
}

log() {
  file=$state/send.log
  printf '%s %s\n' "$(kst "$now" +%Y-%m-%dT%H:%M:%S+09:00)" "$1" >>"$file"
  if [ "$(wc -l <"$file")" -gt $((LOG_LINES + 100)) ]; then
    temporary=$(mktemp "$file.XXXXXX")
    tail -n "$LOG_LINES" "$file" >"$temporary"
    mv -f -- "$temporary" "$file"
  fi
}

# 실패를 기록하고 다음 시도 시각을 정한 뒤 끝낸다.
failed() {
  write_file "$state/next_try" "$((now + $2))"
  log "failed ($1): $3"
  warn "Failed: $3"
  exit "$1"
}

with_timeout() {
  seconds=$1
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$seconds" "$@"
  else
    "$@"
  fi
}

lock() {
  mkdir -p "$state"
  chmod 700 "$state"
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$state/lock"
    flock -n 9 || exit 0
  else
    # flock이 없으면 폴더를 잠금으로 쓴다. 1시간보다 오래된 잠금은 끝난 실행의 것이다.
    if ! mkdir "$state/lock.d" 2>/dev/null; then
      if [ -n "$(find "$state/lock.d" -maxdepth 0 -mmin +60 2>/dev/null)" ]; then
        rmdir "$state/lock.d" 2>/dev/null || true
        mkdir "$state/lock.d" 2>/dev/null || exit 0
      else
        exit 0
      fi
    fi
    trap 'rmdir "$state/lock.d" 2>/dev/null || true; cleanup' EXIT
  fi
}

run() {
  read_conf
  lock
  now=$(now_epoch)
  today=$(kst "$now" +%Y-%m-%d)
  if [ "$1" = scheduled ]; then
    [ "$(kst "$now" +%H | sed 's/^0//')" -ge "$START_HOUR" ] || exit 0
    if [ -f "$state/last_sent" ] && [ "$(cat "$state/last_sent")" = "$today" ]; then
      exit 0
    fi
    next=0
    if [ -f "$state/next_try" ]; then next=$(cat "$state/next_try"); fi
    fits '[0-9]{1,12}' "$next" || next=0
    # 시계가 앞서 있던 동안 정한 먼 시각 때문에 오래 멈추지 않게 한다.
    [ "$next" -le $((now + RETRY_LATER)) ] || next=0
    [ "$now" -ge "$next" ] || exit 0
  fi
  [ -f "$collector" ] || failed "$EXIT_CONFIG" "$RETRY_LATER" "kisa-sec-collect.sh is missing next to this script"
  command -v sftp >/dev/null 2>&1 || failed "$EXIT_CONFIG" "$RETRY_LATER" 'sftp is not installed'

  work=$(mktemp -d "${TMPDIR:-/tmp}/kisa-sec-send.XXXXXX")
  case $work in *'"'* | *"$newline"*) failed "$EXIT_CONFIG" "$RETRY_LATER" 'TMPDIR contains a quote or line break' ;; esac
  if ! with_timeout 600 sh "$collector" "$work/inventory.tsv" 2>"$work/collect.err"; then
    failed "$EXIT_COLLECT" "$RETRY_LATER" "collection: $(tail -n 2 "$work/collect.err" | tr '\n' ' ')"
  fi
  # 관제 노드의 점검 계정(kisa-read 그룹)이 읽을 수 있게 보낸다.
  chmod 0640 "$work/inventory.tsv"
  ssh_config >"$work/ssh_config"
  # 반쯤 올라온 파일을 점검이 읽지 않게, 다른 이름으로 올린 뒤 한 번에 바꾼다.
  printf 'put -f "%s" %s.part\nrename %s.part %s\n' \
    "$work/inventory.tsv" "$REMOTE" "$REMOTE" "$REMOTE" >"$work/batch"
  set +e
  with_timeout 300 sftp -F "$work/ssh_config" -b "$work/batch" "$ALIAS" \
    >"$work/out" 2>"$work/err" </dev/null
  status=$?
  set -e
  reason=$(tr -d '\r' <"$work/err" | grep -v '^$' | tail -n 3 | tr '\n' ' ')
  if [ "$status" -eq 0 ]; then
    write_file "$state/last_sent" "$today"
    rm -f -- "$state/next_try"
    log "sent $(wc -c <"$work/inventory.tsv" | tr -d ' ') bytes to $host"
    say "Sent to $host."
    exit 0
  fi
  # sftp의 종료 코드로는 원인을 가를 수 없어(연결, 호스트 키, 인증 모두 255) 문구로 가른다.
  if [ "$status" -eq 1 ]; then
    failed "$EXIT_REFUSED" "$RETRY_LATER" "control node refused the file: $reason"
  fi
  if grep -Eq 'Host key verification failed|HOST IDENTIFICATION HAS CHANGED|host key is known' "$work/err"; then
    failed "$EXIT_AUTH" "$RETRY_LATER" "host key does not match: $reason"
  fi
  if grep -q 'Permission denied' "$work/err"; then
    failed "$EXIT_AUTH" "$RETRY_LATER" "not registered on the control node or wrong address: $reason"
  fi
  failed "$EXIT_CONNECT" "$RETRY_SOON" "cannot connect (exit $status): $reason"
}

source_address() {
  found=
  if command -v ip >/dev/null 2>&1; then
    found=$(ip route get "$1" 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -n 1)
  fi
  if [ -z "$found" ] && command -v hostname >/dev/null 2>&1; then
    found=$(hostname -I 2>/dev/null | awk '{ print $1 }')
  fi
  printf '%s\n' "${found:--}"
}

has_user_systemd() {
  command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

# systemd 버전(첫 줄 "systemd 255 (255.4-1ubuntu8)"의 숫자). 없으면 0.
systemd_version() {
  version=$(systemctl --version 2>/dev/null | awk 'NR == 1 && $1 == "systemd" { print $2 }') || version=
  version=${version%%[!0-9]*}
  printf '%s\n' "${version:-0}"
}

# 이 세션에서 systemd 사용자 타이머를 쓸 수 있는지.
user_timer() {
  command -v systemctl >/dev/null 2>&1 || return 1
  [ "$(systemd_version)" -ge "$TIMER_SYSTEMD" ] || return 1
  has_user_systemd
}

# --value는 systemd 230부터 있어 쓰지 않는다.
linger_on() {
  loginctl show-user "$(id -un)" --property=Linger 2>/dev/null | grep -qx 'Linger=yes'
}

remove_cron() {
  command -v crontab >/dev/null 2>&1 || return 0
  current=$(crontab -l 2>/dev/null) || return 0
  case $current in *"$MARK"*) ;; *) return 0 ;; esac
  printf '%s\n' "$current" | grep -vF -- "$MARK" | crontab -
}

remove_systemd() {
  if [ -f "$units/kisa-sec-send.timer" ] && has_user_systemd; then
    systemctl --user disable --now kisa-sec-send.timer >/dev/null 2>&1 || true
  fi
  rm -f -- "$units/kisa-sec-send.timer" "$units/kisa-sec-send.service"
  if has_user_systemd; then systemctl --user daemon-reload >/dev/null 2>&1 || true; fi
}

install_cron() {
  command -v crontab >/dev/null 2>&1 || return 1
  current=$(crontab -l 2>/dev/null) || current=
  line="*/10 * * * * /bin/sh \"\$HOME/.local/share/kisa-secmatch/kisa-sec-send.sh\" >/dev/null 2>&1 $MARK"
  {
    if [ -n "$current" ]; then printf '%s\n' "$current" | grep -vF -- "$MARK" || true; fi
    printf '%s\n' "$line"
  } | crontab - || return 1
}

install_systemd() {
  mkdir -p "$units"
  write_file "$units/kisa-sec-send.service" '[Unit]
Description=Send the installed software list to the kisa-secmatch control node

[Service]
Type=oneshot
ExecStart=/bin/sh "%h/.local/share/kisa-secmatch/kisa-sec-send.sh"'
  write_file "$units/kisa-sec-send.timer" '[Unit]
Description=Run kisa-sec-send every 10 minutes

[Timer]
OnCalendar=*:0/10
RandomizedDelaySec=120

[Install]
WantedBy=timers.target'
  systemctl --user daemon-reload && systemctl --user enable --now kisa-sec-send.timer >/dev/null 2>&1
}

# 로그아웃한 뒤에도 도는 방법을 고른다. 결과는 scheduled에 남긴다.
install_schedule() {
  scheduled=none
  case $1 in
    none) ;;
    systemd)
      if command -v systemctl >/dev/null 2>&1 && [ "$(systemd_version)" -lt "$TIMER_SYSTEMD" ]; then
        die "$EXIT_CONFIG" "systemd $(systemd_version) is too old for the timer (needs $TIMER_SYSTEMD or later). Use --schedule cron."
      fi
      has_user_systemd || die "$EXIT_CONFIG" 'systemctl --user does not work in this session. Log in with ssh (not su), or use --schedule cron.'
      install_systemd || die "$EXIT_CONFIG" 'Could not enable the systemd timer.'
      scheduled=systemd
      ;;
    cron)
      install_cron || die "$EXIT_CONFIG" 'Could not install the cron entry (is cron installed and allowed?).'
      scheduled=cron
      ;;
    auto)
      timer=no
      if user_timer; then
        timer=yes
        # 권한이 없으면 비밀번호를 묻지 않고 넘어간다.
        linger_on || loginctl --no-ask-password enable-linger "$(id -un)" >/dev/null 2>&1 || true
      fi
      if [ "$timer" = yes ] && linger_on && install_systemd; then
        scheduled=systemd
      elif install_cron; then
        scheduled=cron
      elif [ "$timer" = yes ] && install_systemd; then
        # 로그인한 동안에만 돈다. linger를 켜야 한다.
        scheduled=systemd-login
      fi
      ;;
  esac
  case $scheduled in
    systemd | systemd-login) remove_cron ;;
    cron) remove_systemd ;;
    none)
      # 직접 돌리겠다고 정하면 앞서 넣은 예약 실행을 지운다. 둘 다 못 넣은 경우도 같다.
      remove_cron
      remove_systemd
      ;;
  esac
  write_file "$state/schedule" "$scheduled"
}

registration() {
  say "$name $(source_address "$host") $(cut -d ' ' -f 1,2 "$config/upload_key.pub")"
}

setup() {
  [ -n "$host" ] || usage
  check_host "$host" || die "$EXIT_CONFIG" 'CONTROL_IP must be an IP address.'
  check_port "$port" || die "$EXIT_CONFIG" 'Bad port.'
  check_host_key "$host_key" || die "$EXIT_CONFIG" 'Bad --host-key. Copy it from: kisa-secmatch upload hostkey'
  if [ -z "$name" ]; then
    name=$(uname -n | cut -d . -f 1 | tr '[:upper:]' '[:lower:]')
    check_name "$name" || die "$EXIT_CONFIG" "This server's name ($name) does not fit the rule. Give --name: 1-15 characters, lowercase letters, digits, and -, starting with a letter."
  fi
  check_name "$name" || die "$EXIT_CONFIG" 'Bad --name: 1-15 characters, lowercase letters, digits, and -, starting with a letter (not read or upload).'
  case $schedule in auto | systemd | cron | none) ;; *) usage ;; esac
  for program in sftp ssh-keygen; do
    command -v "$program" >/dev/null 2>&1 || die "$EXIT_CONFIG" "$program is missing. Install openssh-client (Ubuntu, Debian) or openssh-clients (Rocky, RHEL)."
  done
  [ -f "$collector" ] || die "$EXIT_CONFIG" "kisa-sec-collect.sh must be in the same folder: $here"

  # 지원하지 않는 배포판이면 설정하기 전에 알린다.
  work=$(mktemp -d "${TMPDIR:-/tmp}/kisa-sec-send.XXXXXX")
  sh "$collector" "$work/check.tsv" || die "$EXIT_COLLECT" 'Collection does not work on this server.'

  mkdir -p "$config" "$state" "$share"
  chmod 700 "$config" "$state" "$share"
  if [ "$new_key" = 1 ]; then rm -f -- "$config/upload_key" "$config/upload_key.pub"; fi
  if [ ! -f "$config/upload_key" ]; then
    # 자동 실행이라 암호가 없다. 관제 노드에서 이 키로는 이 서버의 폴더에 파일 하나만 쓸 수 있다.
    ssh-keygen -q -t ed25519 -N '' -C "kisa-secmatch $name" -f "$config/upload_key" </dev/null
  fi
  write_file "$config/send.conf" "# kisa-secmatch send settings
host=$host
port=$port
name=$name"
  write_file "$config/known_hosts" "$ALIAS $host_key"
  if [ "$here" != "$share" ]; then
    for script in kisa-sec-send.sh kisa-sec-collect.sh; do
      cp -- "$here/$script" "$share/$script.new"
      mv -f -- "$share/$script.new" "$share/$script"
    done
  fi
  install_schedule "$schedule"

  say 'Setup done.'
  say 'Add this line to the list on the control node, then run: kisa-secmatch upload add --list LIST_FILE'
  say ''
  registration
  say ''
  if [ "$(source_address "$host")" = - ]; then
    warn 'Could not find the address this server uses to reach the control node. Replace - with it.'
  fi
  case $scheduled in
    systemd) say 'Schedule: systemd user timer, every 10 minutes (sends once a day from 08:00 KST).' ;;
    cron) say 'Schedule: cron, every 10 minutes (sends once a day from 08:00 KST).' ;;
    systemd-login)
      warn 'Schedule: systemd user timer, but it runs only while you are logged in.'
      warn "Ask an administrator to run: sudo loginctl enable-linger $(id -un)"
      exit "$EXIT_CONFIG"
      ;;
    none)
      if [ "$schedule" = none ]; then
        say 'Schedule: none (--schedule none). Run this script every 10 minutes yourself.'
      else
        warn 'Could not set up a schedule: neither cron nor a lingering systemd user timer is available.'
        warn "Ask an administrator to run 'sudo loginctl enable-linger $(id -un)' and run --setup again, or install cron."
        exit "$EXIT_CONFIG"
      fi
      ;;
  esac
  say 'It sends after the control node registers this server. To send now: sh ~/.local/share/kisa-secmatch/kisa-sec-send.sh --now'
}

status() {
  read_conf
  now=$(now_epoch)
  say "Version: $VERSION"
  say "Control node: $host port $port, account kisa-$name"
  say "Key: $(ssh-keygen -lf "$config/upload_key.pub" | cut -d ' ' -f 2)"
  say "Schedule: $(cat "$state/schedule" 2>/dev/null || echo unknown)"
  if [ -f "$state/last_sent" ]; then say "Last sent: $(cat "$state/last_sent") (KST)"; fi
  if [ -f "$state/next_try" ]; then say "Next try after: $(kst "$(cat "$state/next_try")" '+%Y-%m-%d %H:%M') (KST)"; fi
  say 'Line for the control node:'
  registration
  if [ -f "$state/send.log" ]; then
    say 'Recent log:'
    tail -n 10 "$state/send.log"
  fi
}

uninstall() {
  remove_cron
  remove_systemd
  name=$(sed -n 's/^name=//p' "$config/send.conf" 2>/dev/null || true)
  rm -rf -- "$config" "$state" "$share"
  say 'Removed the schedule, key, settings, and log.'
  if [ -n "$name" ]; then
    say "On the control node, run: kisa-secmatch upload remove $name"
  fi
}

mode=scheduled
host=
host_key=
port=22
name=
schedule=auto
new_key=0
while [ "$#" -gt 0 ]; do
  case $1 in
    --setup | --host-key | --port | --name | --schedule)
      [ "$#" -ge 2 ] || usage
      case $1 in
        --setup)
          mode=setup
          host=$2
          ;;
        --host-key) host_key=$2 ;;
        --port) port=$2 ;;
        --name) name=$2 ;;
        --schedule) schedule=$2 ;;
      esac
      shift 2
      ;;
    --new-key)
      new_key=1
      shift
      ;;
    --now | --status | --uninstall)
      mode=${1#--}
      shift
      ;;
    -h | --help) usage 0 ;;
    *) usage ;;
  esac
done

case $mode in
  setup) setup ;;
  status) status ;;
  uninstall) uninstall ;;
  now) run now ;;
  scheduled) run scheduled ;;
esac

#!/bin/sh
# 이 서버에 설치된 패키지 목록을 파일로 저장한다.
# 읽기만 하며 root 권한과 네트워크가 필요 없다.
# 사용법: sh kisa-sec-collect.sh 결과파일
# 결과 형식: shared/INVENTORY-FORMAT.md
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
HOME=/
export PATH LC_ALL HOME
# 실행한 사람의 설정 때문에 다른 패키지 목록을 읽지 않게 한다.
unset DPKG_ADMINDIR DPKG_ROOT APT_CONFIG RPM_CONFIGDIR XDG_CONFIG_HOME

FORMAT_VERSION=1
COLLECTOR_VERSION=0.1.0
EXIT_CONFIG=2
EXIT_COLLECT=3

# 끝까지 성공했을 때만 0으로 바꾼다. 중간에 멈추면 항상 실패로 끝난다.
code=$EXIT_COLLECT
work=

finish() {
  if [ "$code" -ne 0 ]; then
    # 패키지 명령이 남긴 오류를 보여 줘야 원인을 알 수 있다.
    if [ -n "$work" ] && [ -s stderr ]; then cat stderr >&2; fi
    echo 'Collection failed.' >&2
  fi
  if [ -n "$work" ]; then cd / && rm -rf -- "$work"; fi
  exit "$code"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM

fail() {
  code=$1
  echo "$2" >&2
  exit 1
}

# 탭과 줄바꿈이 아닌 제어 문자를 지운다.
clean() {
  tr -d '\000-\010\013-\037\177' <"$1" >"$2"
}

# 설치된 버전을 제공하는 저장소를 찾는다. nginx.org나 PPA에서 받은 패키지와
# backports는 버전 체계가 달라 배포판 자료와 그대로 비교하면 안 된다.
find_origins() {
  # 캐시 파일을 만들지 않게 한다.
  set -- -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
  apt-cache "$@" policy >sources 2>apt-stderr || return 1
  # 이름 형식이 맞는 것만 인자로 넘긴다.
  awk -F '\t' '$2 !~ /^.[nc]/ && $1 ~ /^[a-z0-9][a-z0-9+.:_-]*$/ { print $1 }' packages |
    xargs apt-cache "$@" policy >versions 2>>apt-stderr || return 1
  awk '
    function rest(  text, i) {
      text = $2
      for (i = 3; i <= NF; i++) text = text " " $i
      return text
    }
    # "v=24.04,o=Ubuntu,a=noble"에서 key의 값을 찾는다. 값에 쉼표가 있을 수 있다.
    function field(key,  text, start) {
      text = $0
      sub(/^ *release /, ",", text)
      start = index(text, "," key "=")
      if (!start) return ""
      text = substr(text, start + 3)
      if (match(text, /,[a-z]=/)) text = substr(text, 1, RSTART - 1)
      gsub(/[|\/]/, " ", text)
      return text
    }
    BEGIN { overview = ARGV[1] }
    FILENAME == overview && $1 ~ /^-?[0-9]+$/ {
      source = rest()
      name[source] = "unlabeled//"
      next
    }
    FILENAME == overview && $1 == "release" {
      origin = field("o")
      name[source] = (origin == "" ? "unlabeled" : origin) "/" field("a") "/" field("n")
      next
    }
    FILENAME == overview { next }
    /^[^ ]/ { package = substr($0, 1, length($0) - 1); installed = 0; next }
    /^ \*\*\* / { installed = 1; next }
    /^     [^ ]/ { installed = 0; next }
    installed && $1 ~ /^-?[0-9]+$/ {
      source = rest()
      # 설치 기록 자체(/var/lib/dpkg/status)는 저장소가 아니다.
      if (source ~ /^\// || !(source in name)) next
      if (seen[package, name[source]]++) next
      if (package in list) list[package] = list[package] "|" name[source]
      else list[package] = name[source]
    }
    END { for (package in list) print package "\t" list[package] }
  ' sources versions >origins || return 1
  [ ! -s apt-stderr ]
}

# packages의 열: 조회 이름, 상태, 이름, 버전, 아키텍처, 원본, 원본 버전, 모듈, 만든 곳
# 만든 곳은 자유롭게 적는 값이라 마지막에 둔다. 그 안의 탭은 공백으로 바꾸고,
# 줄바꿈 때문에 나뉜 줄은 실패로 센다.
write_rows() {
  awk -F '\t' -v OFS='\t' -v kind="$1" -v source="$2" -v failed="$3" -v native="$4" '
    FILENAME == ARGV[1] { origin[$1] = $2; next }
    # 둘째 글자가 n이나 c면 지운 패키지다. 업데이트를 고정(hold)한 패키지는 남긴다.
    kind == "deb" && $2 ~ /^.[nc]/ { next }
    # 저장소의 서명 키이며 프로그램이 아니다.
    kind == "rpm" && $3 == "gpg-pubkey" { next }
    NF < 9 || $3 == "" || $4 == "" { failed++; next }
    {
      for (i = 10; i <= NF; i++) $9 = $9 " " $i
      for (i = 1; i <= 9; i++) if ($i == "(none)") $i = ""
      sub(/ +$/, "", $2)
      key = $1
      if (!(key in origin) && ($5 == native || $5 == "all")) key = $3
      print "pkg", kind, $3, $4, $5, $6, $7, $8, $9, origin[key], $2
      count++
    }
    END {
      print "source", source, count + 0, failed + 0
      if (!count) exit 1
    }' origins packages >>rows || fail "$EXIT_COLLECT" 'No installed packages were found.'
}

collect_deb() {
  # shellcheck disable=SC2016 # dpkg-query가 해석하는 이름이다.
  dpkg-query -W -f='${binary:Package}\t${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t\t${Maintainer}\n' \
    >all 2>stderr
  clean all packages
  failed=0
  if [ -s stderr ]; then failed=1; fi
  if find_origins; then missed=0; else missed=1; fi
  cat stderr apt-stderr >&2
  : >stderr
  write_rows deb dpkg "$failed" "$(dpkg --print-architecture)"
  printf 'source\tapt-origin\t%s\t%s\n' "$(wc -l <origins | tr -d ' ')" "$missed" >>rows
}

collect_rpm() {
  # 모듈 정보가 없는 오래된 rpm에서는 이 항목을 요청하면 전체가 실패한다.
  rpm --querytags >tags
  module=
  if grep -qx MODULARITYLABEL tags; then module='%{MODULARITYLABEL}'; fi
  # 서명이 오래된 외부 패키지는 새 rpm이 오류를 내고 목록에서 뺀다. 설치된 것을
  # 빠짐없이 적는 것이 목적이므로 서명은 확인하지 않는다.
  rpm -qa --nosignature --nodigest --qf "%{NAME}\\t\\t%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t\\t$module\\t%{VENDOR}\\n" \
    >all 2>stderr
  # rpm은 목록을 읽다가 멈춰도 종료 코드 0으로 끝난다. 오류 문구로 확인한다.
  if grep -qi '^error:' stderr; then
    fail "$EXIT_COLLECT" 'The rpm database could not be read completely.'
  fi
  clean all packages
  failed=0
  if [ -s stderr ]; then failed=1; fi
  cat stderr >&2
  : >stderr
  write_rows rpm rpm "$failed" ''
}

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  fail "$EXIT_CONFIG" 'Usage: sh kisa-sec-collect.sh OUTPUT_FILE'
fi
case $1 in
  /*) output=$1 ;;
  *) output=$(pwd)/$1 ;;
esac
# root로 실행하면 /dev/null 같은 장치 파일도 일반 파일로 바꿀 수 있다.
case $output in
  /dev/*) fail "$EXIT_CONFIG" 'The output path must be a regular file.' ;;
esac
if [ -e "$output" ] && [ ! -f "$output" ]; then
  fail "$EXIT_CONFIG" 'The output path must be a regular file.'
fi

release=/etc/os-release
[ -r "$release" ] || release=/usr/lib/os-release
[ -r "$release" ] || fail "$EXIT_CONFIG" 'os-release was not found.'

# 결과와 같은 폴더에서 만들어야 마지막에 한 번에 바꿀 수 있다.
work=$(mktemp -d "$output.XXXXXX") || fail "$EXIT_CONFIG" 'Cannot write to the output folder.'
# 안으로 들어가 상대 경로만 쓴다. 결과 폴더의 주인이 임시 폴더를 링크로 바꿔도
# 다른 파일을 덮어쓰지 않는다. 2700은 setgid 폴더 안에 만들었을 때의 권한이다.
cd "$work"
case $(stat -c '%u:%a' .) in
  "$(id -u):700" | "$(id -u):2700") ;;
  *) fail "$EXIT_CONFIG" 'The output folder is not safe or is a network share. Save to a local folder and copy the file.' ;;
esac
[ -z "$(ls -A)" ] || fail "$EXIT_CONFIG" 'The temporary folder is not empty.'
: >stderr
: >apt-stderr
: >origins

# 파일 안의 변수가 이 스크립트의 변수를 바꾸지 않게 따로 실행한다.
(
  # shellcheck disable=SC1090 # 배포판이 제공하는 파일이다.
  . "$release"
  printf '%s\n' "${ID:-}" "${ID_LIKE:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-}"
) >os-values
clean os-values os-clean
tr '\t' ' ' <os-clean >os
{
  read -r id
  read -r like
  read -r version
  read -r pretty
} <os

if [ -z "$id" ] || [ -z "$version" ]; then
  # Debian testing처럼 버전이 없으면 어느 배포판 자료와 비교할지 정할 수 없다.
  fail "$EXIT_CONFIG" 'os-release has no ID or VERSION_ID.'
fi

printf 'os\tlinux\t%s\t%s\t%s\t%s\t%s\n' \
  "$id" "$version" "$(uname -r)" "$(uname -m)" "$pretty" >rows
case " $id $like " in
  *' debian '*) collect_deb ;;
  *' rhel '* | *' fedora '*) collect_rpm ;;
  *) fail "$EXIT_CONFIG" 'This Linux distribution is not supported.' ;;
esac

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
{
  printf '#format\t%s\n#collector\t%s\n' "$FORMAT_VERSION" "$COLLECTOR_VERSION"
  printf '#host\t%s\t%s\n' "$(uname -n)" "$now"
  cat rows
  printf '#end\t%s\n' "$(wc -l <rows | tr -d ' ')"
} >result
# -T가 없으면 그사이 결과 경로가 폴더로 바뀌었을 때 그 안에 저장한다.
mv -fT -- result "$output"
code=0

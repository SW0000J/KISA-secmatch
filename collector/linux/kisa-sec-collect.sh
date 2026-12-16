#!/bin/sh
# 이 서버에 설치된 패키지 목록을 파일로 저장한다.
# 읽기만 하며 root 권한과 네트워크가 필요 없다.
# 사용법: sh kisa-sec-collect.sh 결과파일
# 결과 형식: shared/INVENTORY-FORMAT.md
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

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
    if [ -n "$work" ] && [ -s "$work/stderr" ]; then cat "$work/stderr" >&2; fi
    echo 'Collection failed.' >&2
  fi
  [ -z "$work" ] || rm -rf -- "$work"
  exit "$code"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM

fail() {
  code=$1
  echo "$2" >&2
  exit 1
}

# 모든 행의 열 수를 확인하고, 읽은 건수와 실패한 건수를 source 행으로 남긴다.
# 열 안의 제어 문자는 지운다. 줄바꿈이 섞인 값은 열 수가 달라져 실패로 센다.
add_packages() {
  errors=0
  if [ -s "$work/stderr" ]; then
    # 명령이 성공했어도 오류를 남겼으면 일부가 빠졌을 수 있다.
    cat "$work/stderr" >&2
    : >"$work/stderr"
    errors=1
  fi
  tr -d '\000-\010\013-\037\177' <"$work/packages" | awk -F '\t' -v OFS='\t' \
    -v source="$1" -v failed="$errors" '
    NF != 11 { failed++; next }
    {
      for (i = 1; i <= NF; i++) if ($i == "(none)") $i = ""
      print
      count++
    }
    END {
      print "source", source, count + 0, failed + 0
      if (!count) exit 1
    }' >>"$work/rows" || fail "$EXIT_COLLECT" 'No installed packages were found.'
}

# 설치된 버전을 제공하는 저장소의 이름(Origin)을 찾는다. nginx.org나 PPA에서 받은
# 패키지는 배포판과 버전 체계가 달라 배포판 자료와 비교하면 안 된다.
find_origins() {
  # 캐시 파일을 만들지 않게 한다.
  set -- -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
  apt-cache "$@" policy >"$work/sources" || return 1
  cut -f 1 "$work/dpkg" | xargs apt-cache "$@" policy >"$work/policy" || return 1
  awk '
    function rest(  text, i) {
      text = $2
      for (i = 3; i <= NF; i++) text = text " " $i
      return text
    }
    BEGIN { overview = ARGV[1] }
    FILENAME == overview && $1 ~ /^-?[0-9]+$/ { source = rest(); name[source] = "unlabeled"; next }
    FILENAME == overview && $1 == "release" && match($0, /[ ,]o=[^,]+/) {
      name[source] = substr($0, RSTART + 3, RLENGTH - 3)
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
      if (package in list) list[package] = list[package] "," name[source]
      else list[package] = name[source]
    }
    END { for (package in list) print package "\t" list[package] }
  ' "$work/sources" "$work/policy" >"$work/origins" || return 1
}

collect_deb() {
  # shellcheck disable=SC2016 # dpkg-query가 해석하는 이름이다.
  dpkg-query -W -f='${binary:Package}\t${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${Maintainer}\n' \
    >"$work/all" 2>"$work/stderr"
  # 둘째 글자가 n이나 c면 지운 패키지다. 업데이트를 고정(hold)한 패키지는 남긴다.
  awk -F '\t' '$2 !~ /^.[nc]/' "$work/all" >"$work/dpkg"

  : >"$work/origins"
  if find_origins; then missed=0; else missed=1; fi
  awk -F '\t' -v OFS='\t' '
    FILENAME == ARGV[1] { origin[$1] = $2; next }
    {
      # 값에 탭이 있으면 열 수를 그대로 어긋나게 두어 실패로 세게 한다.
      extra = ""
      for (i = 9; i <= NF; i++) extra = extra OFS $i
      key = ($1 in origin) ? $1 : $3
      sub(/ +$/, "", $2)
      print "pkg", "deb", $3, $4, $5, $6, $7, "", $8, origin[key], $2 extra
    }' "$work/origins" "$work/dpkg" >"$work/packages"
  add_packages dpkg
  printf 'source\tapt-origin\t%s\t%s\n' "$(wc -l <"$work/origins" | tr -d ' ')" \
    "$missed" >>"$work/rows"
}

collect_rpm() {
  # 모듈 정보가 없는 오래된 rpm에서는 이 항목을 요청하면 전체가 실패한다.
  rpm --querytags >"$work/tags"
  module=
  if grep -qx MODULARITYLABEL "$work/tags"; then module='%{MODULARITYLABEL}'; fi
  rpm -qa --qf "pkg\\trpm\\t%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t\\t$module\\t%{VENDOR}\\t\\t\\n" \
    >"$work/all" 2>"$work/stderr"
  # gpg-pubkey는 저장소의 서명 키이며 프로그램이 아니다.
  awk -F '\t' '$3 != "gpg-pubkey"' "$work/all" >"$work/packages"
  add_packages rpm
}

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  fail "$EXIT_CONFIG" 'Usage: sh kisa-sec-collect.sh OUTPUT_FILE'
fi
case $1 in
  /*) output=$1 ;;
  *) output=./$1 ;;
esac
[ ! -d "$output" ] || fail "$EXIT_CONFIG" 'The output path is a directory.'

release=/etc/os-release
[ -r "$release" ] || release=/usr/lib/os-release
[ -r "$release" ] || fail "$EXIT_CONFIG" 'os-release was not found.'

# 결과와 같은 폴더에서 만들어야 마지막에 한 번에 바꿀 수 있다.
work=$(mktemp -d "$output.XXXXXX") || fail "$EXIT_CONFIG" 'Cannot write to the output folder.'

# 파일 안의 변수가 이 스크립트의 변수를 바꾸지 않게 따로 실행한다.
(
  # shellcheck disable=SC1090 # 배포판이 제공하는 파일이다.
  . "$release"
  printf '%s\n' "${ID:-}" "${ID_LIKE:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-}"
) >"$work/os"
{
  read -r id
  read -r like
  read -r version
  read -r pretty
} <"$work/os"

printf 'os\tlinux\t%s\t%s\t%s\t%s\t%s\n' \
  "$id" "$version" "$(uname -r)" "$(uname -m)" "$pretty" >"$work/rows"
case " $id $like " in
  *' debian '*) collect_deb ;;
  *' rhel '* | *' fedora '*) collect_rpm ;;
  *) fail "$EXIT_CONFIG" 'This Linux distribution is not supported.' ;;
esac

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
{
  printf '#format\t%s\n#collector\t%s\n' "$FORMAT_VERSION" "$COLLECTOR_VERSION"
  printf '#host\t%s\t%s\n' "$(uname -n)" "$now"
  cat "$work/rows"
  printf '#end\t%s\n' "$(wc -l <"$work/rows" | tr -d ' ')"
} >"$work/result"
# -T가 없으면 그사이 결과 경로가 폴더로 바뀌었을 때 그 안에 저장한다.
mv -fT -- "$work/result" "$output"
code=0

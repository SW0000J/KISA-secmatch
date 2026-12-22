# KISA-secmatch

KISA 보안공지에 나온 취약점이 내 컴퓨터에 설치된 소프트웨어에 있는지 확인하고, 업데이트할 버전을 알려 주는 도구입니다.

> **KISA(한국인터넷진흥원)와 관련 없는 비공식 도구입니다.** 결과는 참고용이며, 조치 전에 제조사 공지를 확인하세요.

## 지금 되는 것

- 이 도구를 돌리는 컴퓨터(관제 노드)는 Windows와 Linux 어느 쪽이든 됩니다. 관제 노드는 자기 자신을 점검하고, 다른 컴퓨터에서 만든 수집 결과도 점검합니다.
- Windows PC의 설치 목록과 Windows 빌드 번호를 읽습니다. 관리자 권한이 필요 없습니다.
- KISA 보안공지와 KNVD에 나온 취약점을 CVE 원본과 대조해 판정합니다. Windows 자체는 Microsoft 보안 업데이트 자료와 비교합니다.
- Ubuntu, Debian, Rocky 서버에서 수집한 패키지 목록도 같은 방식으로 점검합니다. 확인한 OS와 버전은 [지원 OS](#지원-os)에 있습니다.
- 여러 대의 수집 결과를 한 번에 점검해 한 화면에 모읍니다.
- VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다. 보내는 쪽과 관제 노드 모두 Linux와 Windows를 지원합니다.
- 결과를 HTML 파일로 만듭니다.
- 정기 점검에서 새로 생긴 취약점을 등록한 주소로 메일로 알립니다.

> **최근 90일의 KISA 공지와 KNVD에 없는 취약점은 점검하지 않습니다.** 결과가 없어도 안전하다는 뜻이 아닙니다. 자동 보안 업데이트를 함께 켜 두세요.

## 지원 OS

✅는 GitHub의 자동 시험이나 실제 실행으로 확인한 것입니다. "미시험"은 같은 방식이라 될 것으로 보지만 확인하지 않은 것입니다.

| OS | 수집 | 보내기 | 예약 실행 | 관제 노드 | 판정 |
|---|---|---|---|---|---|
| Ubuntu 22.04, 24.04 | ✅ | ✅ | ✅ 타이머 | ✅ 24.04 | 공식 자료와 대조 |
| Ubuntu 20.04 | ✅ | ✅ | ✅ 타이머 | 미시험 | 같은 방식으로 비교 (이 버전은 대조 안 함) |
| Debian 12, 13 | ✅ | ✅ | ✅ 타이머 | ✅ 13 | 공식 자료와 대조 |
| Debian 11 | ✅ | ✅ | ✅ 타이머 | 미시험 | 같은 방식으로 비교 (이 버전은 대조 안 함) |
| Rocky 8, 9, 10 | ✅ | ✅ | ✅ 타이머 | ✅ 8, 9 | 공식 자료와 대조 |
| AlmaLinux 9 | ✅ | ✅ | ✅ 타이머 | 미시험 | Red Hat 자료로 비교 |
| Oracle Linux 9 | ✅ | ✅ | ✅ 타이머 | 미시험 | 확인 필요 |
| CentOS Stream 9 | ✅ | ✅ | ✅ 타이머 | 미시험 | 확인 필요 |
| CentOS 7 | ✅ | ✅ | ✅ cron | 지원 안 함 | 확인 필요 |
| AlmaLinux 8, Amazon Linux 2023 | ✅ | 미시험 | 미시험 | 미시험 | AlmaLinux는 Red Hat 자료, Amazon은 확인 필요 |
| Windows 11 | ✅ | ✅ | 미시험 | 미시험 | Microsoft 자료 |
| Windows Server 2022, 2025 | ✅ | ✅ | ✅ | ✅ | Microsoft 자료 |
| Windows 10, Server 2019 | 미시험 | 미시험 | 미시험 | 미시험 | Microsoft 자료 |

- **보내기:** 관제 노드에 SFTP로 올립니다. **예약 실행:** 로그아웃하거나 재부팅해도 10분마다 스스로 돕니다. 자세한 것은 [VM이 결과를 올리게 하기](#vm이-결과를-올리게-하기)에 있습니다.
- CentOS 7, Debian 11은 지원이 끝났고, Ubuntu 20.04는 무료 지원이 끝났습니다. 보내기와 점검은 되지만 새 취약점의 수정이 배포판 자료에 나오지 않을 수 있으니 업그레이드를 계획하세요.
- 그 밖의 OS(openSUSE, Alpine, CentOS 6, Windows Server 2016 등)는 지원하지 않습니다. openSUSE와 Alpine은 수집할 때 알리고 멈춥니다.

## 실행

[uv](https://docs.astral.sh/uv/)가 필요합니다. Python 3.12가 없으면 uv가 받아 옵니다(Ubuntu 22.04의 기본 Python은 3.10입니다).

```shell
git clone https://github.com/SW0000J/KISA-secmatch.git
cd KISA-secmatch
uv run kisa-secmatch
```

`--inventory` 없이 실행하면 이 컴퓨터를 수집해 점검합니다. Windows는 PowerShell 수집 스크립트를, Linux는 sh 수집 스크립트를 씁니다(둘 다 관리자 권한이 필요 없음). Linux 관제 노드는 자기 자신도 Linux 판정을 하므로 처음 한 번 `--install-grype`가 필요합니다.

처음에는 공지를 1초에 한 건씩 받으므로 몇 분 걸립니다. 다음부터는 받은 자료를 다시 씁니다. 결과는 `data/report.html`에 저장되고, 실행할 때마다 화면 출력과 종료 코드가 `data/logs/날짜.log`에 남습니다(30일 보관). 정기 실행처럼 화면이 없을 때 이 기록으로 원인을 확인합니다.

| 옵션 | 뜻 |
|---|---|
| `--days 180` | 비교할 KISA 공지 기간. 기본값은 90일이며, 지난 공지의 취약점은 고치지 않았어도 결과에 나오지 않음 |
| `--inventory 경로` | 이 컴퓨터 대신 수집 결과 파일을 점검. Windows와 Linux의 결과 모두 가능. 파일을 여러 개 주거나 폴더를 주면 모두 점검해 한 화면에 모음 |
| `--install-grype` | Linux 판정에 쓰는 Grype를 받아 확인하고 설치 |
| `--data 폴더` | 결과와 받은 자료를 둘 폴더 |
| `--no-open` | 결과 화면을 열지 않음 |
| `--notify` | 지난 알림 이후 새로 생긴 취약점을 등록한 주소로 알림 ([알림](#알림) 참고) |

| 종료 코드 | 뜻 |
|---|---|
| 0 | 정상 |
| 1 | 그 밖의 오류 (`--data` 폴더를 만들거나 쓸 수 없음 등) |
| 3 | 수집 결과를 읽지 못함 |
| 4 | Grype 문제 |
| 5 | 알림 문제 (설정이 없거나, 받는 주소가 없거나, 보내지 못함) |
| 6 | 다른 점검이 같은 `--data` 폴더를 쓰고 있음 |

수집 결과를 일부 읽지 못했는데 알림도 보내지 못했으면 5를 돌려줍니다. 둘 다 출력에 적습니다.

### Linux 서버 점검

서버에서 패키지 목록을 파일로 저장합니다. root 권한과 추가 설치가 필요 없습니다.

```shell
sh kisa-sec-collect.sh server.tsv
```

스크립트는 [collector/linux](collector/linux/kisa-sec-collect.sh)에 있습니다. 만든 파일을 관제 노드로 옮겨 점검합니다.

```shell
uv run kisa-secmatch --inventory server.tsv --install-grype
```

Linux 판정에는 외부 프로그램 [Grype](https://github.com/anchore/grype) 0.122.1을 씁니다. `--install-grype`는 처음 한 번만 필요합니다. 공식 배포 파일(약 30MB)을 받아 공개된 SHA-256과 비교하고, 다르면 설치하지 않습니다. 관제 노드는 Windows(x86-64), Linux(x86-64, ARM64)에서 쓸 수 있습니다.

점검할 때마다 취약점 자료를 220MB쯤 받습니다. 압축을 풀면 약 3.6GB이며 점검이 끝나면 지웁니다. 여러 대를 한 번에 점검하면 한 번만 받습니다.

| 배포판 | 점검 |
|---|---|
| Ubuntu, Debian, Rocky | 배포판의 공식 보안 자료와 항목별로 대조해 확인함 (Ubuntu 커널은 제외) |
| RHEL, AlmaLinux | Rocky와 같은 Red Hat 자료로 비교. 이 배포판의 공식 자료와 대조하지는 않음. AlmaLinux의 모듈은 빌드 번호가 달라 "확인 필요"로 표시 |
| Oracle Linux, Amazon Linux, Fedora, CentOS | 버전을 비교하지 않음. 관련된 취약점을 찾으면 이미 고친 것도 "확인 필요"로 표시하며, 찾지 못하는 것도 있음 |
| openSUSE, Alpine 등 | 지원하지 않음. 수집할 때 알리고 멈춤 |

지원이 끝난 버전(Rocky 8의 PHP 8.0 모듈, Rocky 9의 Java 11 등)은 취약해도 배포판 자료에 나오지 않으므로 "확인 필요"로 표시합니다.

KISA 공지에 나온 취약점의 기록이 배포판 자료에 아예 없으면 같은 이름의 패키지를 "확인 필요"로 표시합니다.

배포판이 아닌 곳(nginx.org, PPA, EPEL 등)에서 받은 패키지는 버전을 비교하지 못합니다. KISA 공지에 나온 제품이면 "확인 필요"로 알려 주므로 공지의 버전과 직접 비교하세요.

### 여러 대 점검

서버와 PC에서 만든 파일을 한 폴더에 모아 그 폴더를 줍니다. 폴더 안의 `.tsv` 파일을 모두 점검하며, 링크는 따라가지 않습니다. 파일 이름을 여러 개 적거나 `servers\web-*.tsv` 같은 패턴을 써도 됩니다.

```shell
uv run kisa-secmatch --inventory servers
```

- 맨 위에 서버별 요약과, 두 대 이상에서 올려야 하는 제품을 보여 줍니다. 서버 이름을 누르면 그 서버의 결과로 갑니다.
- KISA 공지와 Linux 취약점 자료는 서버가 여러 대여도 한 번만 받습니다.
- 읽지 못한 수집 결과가 있으면 나머지만 점검하고 결과 화면에 알립니다. 이때 종료 코드는 3입니다.
- 7일보다 오래된 설치 목록과, 이름이 같은 서버가 여러 번 나오는 것도 알립니다.

### 알림

정기 점검에서 새로 생긴 취약점을 등록한 주소로 메일로 알립니다.

```shell
# 처음 한 번: 보내는 주소와 메일 서버 (포트 25나 587에 STARTTLS, 465에 SSL)
uv run kisa-secmatch notify setup --from alert@example.com --smtp mail.example.com --port 25 --security starttls --user 아이디
uv run kisa-secmatch notify probe            # 비밀번호 없이 서버의 암호화와 로그인 방식 확인
uv run kisa-secmatch notify probe --login    # 비밀번호로 로그인까지 확인 (메일은 보내지 않음)

uv run kisa-secmatch notify add kim@example.com               # 등록 확인 메일을 보냄
uv run kisa-secmatch notify list
uv run kisa-secmatch notify remove kim@example.com
uv run kisa-secmatch notify test                              # 등록한 모든 주소로 시험 메일
uv run kisa-secmatch --inventory servers --notify --no-open   # 정기 실행
```

**비밀번호는 설정 파일에 넣지 않습니다.** 둘 중 하나로 직접 넣으세요.

- **권장:** `--data` 폴더의 `smtp.secret` 파일 첫 줄. 메모장 등으로 만드세요. Linux에서는 `chmod 600`으로 본인만 읽게 해야 하며, 다른 사용자가 읽을 수 있으면 거부합니다. Windows에서는 `--data` 폴더를 본인 사용자 폴더 안에 두세요.
- 환경 변수 `KISA_SECMATCH_SMTP_PASSWORD`. 있으면 파일보다 먼저 씁니다. 명령에 비밀번호를 직접 쓰면 셸의 명령 기록에 남으므로 주의하세요.

비밀번호는 영문, 숫자, 기호만 쓸 수 있습니다(메일 서버 로그인 규칙). 다른 글자가 있으면 비밀번호를 출력하지 않고 멈춥니다.

설정과 비밀번호 파일의 형식은 예시 파일에 있습니다. 실제 값은 들어 있지 않습니다.

- [shared/examples/notify.example.toml](shared/examples/notify.example.toml): `data/notify.toml`로 복사해 값을 바꾸면 됩니다(`notify setup`으로 만들어도 같음).
- [shared/examples/smtp.secret.example](shared/examples/smtp.secret.example): `data/smtp.secret`으로 복사해 첫 줄 `CHANGE-ME`를 비밀번호로 바꿉니다. 바꾸지 않으면 거부합니다.

이 두 예시 파일만 저장소에 올라갑니다. 커밋할 때와 push할 때 예시 값(`example.com`, `CHANGE-ME`)만 들어 있는지 검사해, 실제 값이 들어가면 막습니다.

메일 서버와는 암호화 연결만 씁니다. 서버가 STARTTLS를 지원하지 않거나 인증서가 맞지 않으면 로그인하지 않고 보내지 않습니다. 회사 메일 서버가 사내 인증 기관의 인증서를 쓰면 `setup --cafile 인증서파일`로 더합니다(검증을 끄는 방법은 없습니다).

`setup`을 다시 실행해도 `--smtp`를 주지 않으면 메일 서버 설정은 그대로 둡니다. 메일 서버로 보내지 않고 `data/outbox`에 `.eml` 파일로 저장하려면 `--no-smtp`를 줍니다(메일 프로그램으로 열 수 있음).

일시적인 실패(연결 끊김, 시간 초과, 메일 서버의 4xx "잠시 후 다시" 응답)는 10초, 60초 뒤 두 번 더 보냅니다. 비밀번호 오류, 없는 주소, 인증서 문제처럼 다시 해도 안 되는 실패는 바로 멈춥니다. 그래도 보내지 못하면 알림 기록을 바꾸지 않으므로 다음 실행 때 같은 내용을 다시 보냅니다. 이때는 메일로 알릴 방법이 없으므로 종료 코드 5와 출력으로만 남습니다. `data/logs/날짜.log`와, 작업 스케줄러의 "마지막 실행 결과"나 `systemctl --user status kisa-secmatch`를 확인하세요.

#### 운영 예시: 관제 노드 한 대에서 VM 여러 대

관제 노드는 Windows와 Linux(Ubuntu 등) 어느 쪽이든 됩니다.

1. VM이 매일 관제 노드에 결과를 올리게 합니다([VM이 결과를 올리게 하기](#vm이-결과를-올리게-하기)). 직접 옮긴다면 VM마다 만든 `.tsv`를 관제 노드의 한 폴더(예: `C:\kisa\servers`, `/srv/kisa/servers`)에 모으고, 같은 VM의 새 파일은 덮어쓰세요(오래된 파일이 남으면 이름이 같은 서버로 알립니다).
2. 관제 노드에서 `notify setup`, `notify probe --login`, `notify add`를 한 번 합니다.
3. `uv run kisa-secmatch notify schedule --uploads /srv/kisa-upload`(직접 모으면 `--inventory 수집결과폴더`)가 이 운영체제에 맞는 등록 방법을 절대 경로로 보여 줍니다. 보여 주기만 하고 등록은 하지 않습니다. 컴퓨터의 시간대와 관계없이 한국 시각 09:00에 돌도록 적습니다.
   - **Windows:** PowerShell의 `Register-ScheduledTask`로 작업 스케줄러에 본인 계정으로 등록합니다. 꺼져 있어 놓친 실행은 켜졌을 때 돕니다. 로그아웃한 동안에도 돌리려면 작업 스케줄러에서 "사용자의 로그온 여부에 관계없이 실행"을 고르세요.
   - **Linux:** systemd 사용자 타이머(권장)로 등록합니다. `Persistent=true`라 꺼져 있어 놓친 실행은 켜졌을 때 돕니다. 로그아웃한 동안에도 돌리려면 `loginctl enable-linger`가 필요합니다. cron도 안내하지만 cron은 놓친 실행을 다시 돌리지 않습니다. 시간대 자료(tzdata)가 없는 최소 설치 서버는 systemd가 `Asia/Seoul`을 읽지 못하므로, 그때는 이 컴퓨터 시각으로 바꿔 적고 알립니다. 등록한 뒤 `systemctl --user list-timers`로 다음 실행 시각을 확인하세요.
   - 정기 실행에는 셸에서 정한 환경 변수가 넘어가지 않습니다. 비밀번호는 환경 변수 대신 `smtp.secret`에 두세요. 사내 프록시가 필요하면 service 파일에 `Environment=HTTPS_PROXY=주소`를 더하세요.
4. 메일은 관제 노드에서만 보냅니다. VM에는 메일 설정이 필요 없습니다.
5. 문제가 생기면 `data/logs/날짜.log`를 봅니다.

- 받는 주소는 허용한 도메인만 등록할 수 있습니다. 기본값은 보내는 주소의 도메인이고, `setup --allow 도메인`으로 더할 수 있습니다. 주소를 잘못 써서 회사 밖으로 취약점 정보가 나가지 않게 막습니다.
- 받는 사람마다 **마지막으로 메일을 보낸 때의 결과**와 비교합니다. `--notify` 없이 직접 점검한 것은 기준을 바꾸지 않습니다.
- 메일을 보내는 경우:
  - 새로 업데이트가 필요한 취약점이 생김
  - 실제 악용이 새로 확인됨
  - 새로 빠진 자료가 생기거나 읽지 못한 수집 결과가 생김
  - 업로드 문제(결과 없음, 3일 끊김, 다른 파일)가 새로 생기거나 업로드한 컴퓨터의 이름이 바뀜
  - 점검한 서버가 바뀌거나 수집 결과가 7일보다 오래됨
  - 점검이 끝까지 돌지 못함 (같은 실패는 하루에 한 번)
  - 마지막 메일 뒤 7일이 지남 (주간 확인)
- 새로 생긴 "확인 필요"와 "수정 버전 없음"은 그것만으로는 보내지 않고 다음 메일에 함께 적습니다.
- 빠진 자료가 있는 서버는 사라진 항목을 해결로 보지 않습니다. 자료를 받지 못해 사라진 것을 다음 날 다시 새것으로 알리지 않습니다.
- 메일마다 지금 남아 있는 문제(빠진 자료, 읽지 못한 수집 결과, 업로드 문제, 점검하지 않은 서버, 오래된 수집 결과)를 적고, 새로 생긴 것에는 "(새로)"를 붙입니다.
- 정기 실행 명령은 `notify setup`과 `notify schedule`이 절대 경로를 넣어 보여 줍니다. 작업 스케줄러, systemd, cron은 현재 폴더가 달라 상대 경로를 쓰면 설정을 찾지 못합니다.
- 같은 `--data` 폴더로 점검 두 개를 함께 돌리지 못하게 막습니다. 다른 점검이 6시간 넘게 끝나지 않으면 실패로 알립니다. 폴더가 네트워크 드라이브에 있어 잠글 수 없으면 경고만 하고 계속합니다.

설정(`notify.toml`), 비밀번호(`smtp.secret`), 알림 기록(`notify-state.json`), 저장한 메일(`outbox/*.eml`)은 모두 `--data` 폴더에 있습니다. 설정에는 비밀번호를 적는 칸이 없습니다. 저장소에 올라가지 않게 세 가지로 막습니다.

1. `.gitignore`가 제외합니다.
2. pre-commit 검사가 커밋할 때 이름(대소문자 무시)과 파일 안의 표식으로 막고, push할 때는 올릴 커밋을 하나씩 다시 봅니다. 한 커밋에 넣었다가 다음 커밋에서 지워도 공개 이력에는 남기 때문입니다. 직접 clone했다면 `uv run pre-commit install`로 설치하세요.
3. GitHub 검사도 같은 검사를 돌려 병합을 막습니다. 다만 이것은 push한 뒤라 이미 공개된 상태입니다.

Linux에서는 이 파일들과 결과(`report.html`), 실행 기록(`logs/`)을 본인만 읽고 쓸 수 있게 만들고, 다른 사용자가 고칠 수 있는 설정은 읽지 않습니다. `--data` 폴더를 새로 만들 때도 본인만 쓰게 만듭니다(이미 있는 폴더의 권한은 바꾸지 않습니다). 여럿이 쓰는 서버라면 `/srv` 아래보다 본인 홈 폴더 안에 두세요. 실행 기록에도 서버별 취약점과 받는 주소가 들어가므로, 실행마다 머리줄에 표식을 넣어 실수로 커밋해도 pre-commit 검사가 막습니다. Windows는 폴더 권한을 따르므로 `--data` 폴더를 본인 사용자 폴더 안에 두세요. `C:\` 바로 아래처럼 다른 사용자도 고칠 수 있는 곳에 두면 허용 도메인을 바꿀 수 있습니다.

## VM이 결과를 올리게 하기

VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다. 관제 노드는 VM에 접속하지 않고, VM에 들어갈 열쇠도 갖지 않습니다.

- VM마다 관제 노드에 업로드 전용 계정(`kisa-이름`)이 있습니다. 셸이 없고, 공개키로만 로그인하며, 키는 그 VM의 IP에서만 통합니다.
- 업로드 계정은 자기 폴더의 `in/`에 파일을 쓰고 이름을 바꾸는 것만 할 수 있습니다. 목록 보기, 읽기, 지우기, 링크 만들기, 시각 바꾸기는 막습니다. 다른 VM의 폴더는 보이지 않습니다.
- VM은 처음 접속할 때 묻지 않고, 관제 노드에서 받은 호스트 키와 맞을 때만 보냅니다.
- 도구는 관제 노드와 VM에서 실행할 명령과 스크립트를 보여 주기만 합니다. 시스템은 내용을 확인한 뒤 직접 바꿉니다.

보내는 쪽은 `sftp`만 있으면 되고 root나 관리자 권한이 필요 없습니다. Linux는 openssh-client(Rocky, CentOS는 openssh-clients) 패키지, Windows는 기본으로 들어 있는 `sftp.exe`를 씁니다. 관제 노드에는 OpenSSH 서버가 필요하며, Linux를 권장합니다. 확인한 OS와 버전은 [지원 OS](#지원-os)에 있습니다.

### 순서

관제 노드에서 한 번, VM마다 한 번, 다시 관제 노드에서 한 번 합니다.

```shell
# 1) 관제 노드 준비 (처음 한 번). 스크립트를 저장해 내용을 확인한 뒤 관리자 권한으로 실행
uv run kisa-secmatch upload server -o data/server.sh
sudo sh data/server.sh
# Windows 관제 노드: upload server -o data\server.ps1 → 관리자 PowerShell에서
# powershell -NoProfile -ExecutionPolicy Bypass -File data\server.ps1

# 2) VM에서 실행할 명령 보기 (모든 VM에서 같음)
uv run kisa-secmatch upload hostkey --host 관제노드IP
```

3) VM마다 `collector/linux`의 스크립트 두 개(Windows PC는 `collector/windows`)를 한 폴더에 복사하고, 2)가 보여 준 명령을 보낼 계정으로 실행합니다. Linux는 root가 아니어도 됩니다.

```shell
sh kisa-sec-send.sh --setup 관제노드IP --host-key 'ssh-ed25519 AAAA...'
```

키와 설정을 만들고 10분마다 도는 예약 실행을 등록한 뒤, 관제 노드에 등록할 줄 하나를 출력합니다.

```text
web01 10.1.2.3 ssh-ed25519 AAAA...
```

이름은 컴퓨터 이름에서 가져옵니다. 영문 소문자로 시작하는 1~15자의 소문자, 숫자, `-`가 아니면 `--name`(Windows는 `-Name`)으로 정하라고 알립니다.

4) 출력된 줄을 관제 노드의 목록 파일(예: `data/vms.txt`, 형식은 [vms.example.txt](shared/examples/vms.example.txt))에 모아 등록합니다. VM이 늘면 한 줄을 더하고 다시 실행합니다. 이미 있는 계정은 키, 주소, 권한만 다시 맞춥니다.

```shell
uv run kisa-secmatch upload add --list data/vms.txt -o data/add.sh
sudo sh data/add.sh
uv run kisa-secmatch upload list      # VM마다 마지막 업로드 시각, 크기, 컴퓨터 이름, 문제
```

등록 전에 VM이 먼저 보내 보면 거부되고 1시간 뒤 다시 보내므로, 등록하면 저절로 올라옵니다. 바로 보려면 VM에서 `--now`(Windows는 `-Now`)를 실행합니다.

이 도구는 VM에 접속하지 않으므로 3)을 대신 실행하지 못합니다. VM마다 접속해 실행하거나, 이미 쓰는 관리 도구(Ansible 등)로 한꺼번에 실행하세요. 키는 VM에서 처음 설정할 때 만들므로 VM 이미지에 넣지 마세요(복제한 VM이 같은 키를 쓰게 됨). 목록에 같은 키가 두 번 나오면 등록을 거부합니다.

### 보내는 때

예약 실행은 10분마다 스크립트를 부르고, 스크립트가 한국 시각으로 판단합니다(VM의 시간대와 관계없음).

| 경우 | 하는 일 |
|---|---|
| 08:00 전 | 보내지 않음 |
| 그날 이미 보냄 | 보내지 않음 |
| 연결하지 못함 (관제 노드가 꺼짐, 망 끊김) | 10분 뒤 다시 보냄. 그날 성공할 때까지 |
| 등록이 안 됨, 호스트 키가 다름, 관제 노드가 쓰기를 거부, 수집 실패 | 1시간 뒤 다시 보냄. 사람이 고치면 저절로 올라감 |

점검은 09:00이라 그 전에 여섯 번 시도할 수 있습니다. 09:00이 지나 올라온 결과는 다음 날 점검에 들어갑니다.

- **Linux:** 로그아웃한 뒤에도 도는 systemd 사용자 타이머를 먼저 씁니다(`loginctl enable-linger`가 필요하며, 권한이 없으면 관리자에게 부탁하라고 알림). 쓸 수 없으면 cron에 등록합니다. systemd 229보다 오래된 시스템(CentOS 7은 219)은 타이머 설정을 다 알지 못해 cron을 씁니다. `--schedule cron|systemd|none`으로 정할 수 있고, `none`은 앞서 넣은 예약 실행을 지웁니다. 키와 설정은 `~/.config/kisa-secmatch`, 기록은 `~/.local/state/kisa-secmatch/send.log`(최근 500줄)에 있습니다.
- **Windows:** 작업 스케줄러에 본인 계정으로 등록합니다. 로그온하지 않아도 돌고 창이 뜨지 않는 방식(비밀번호를 저장하지 않음)을 먼저 쓰고, 안 되면 로그온한 동안에만 돕니다. 노트북 배터리로도 돕니다. `-Schedule none`은 앞서 등록한 작업을 지웁니다. 키, 설정, 기록은 `%LOCALAPPDATA%\kisa-secmatch\send`에 있습니다.
- `--status`(Windows `-Status`)는 설정, 관제 노드에 등록할 줄, 최근 기록을 보여 주고, `--uninstall`(Windows `-Uninstall`)은 예약 실행과 키, 설정, 기록을 지웁니다.

| 종료 코드 | 뜻 |
|---|---|
| 0 | 보냄, 또는 아직 보낼 때가 아님 |
| 2 | 설정 문제 |
| 3 | 수집 실패 |
| 4 | 관제 노드에 연결하지 못함 |
| 5 | 등록이 안 됐거나 주소가 다름, 또는 호스트 키가 다름 |
| 6 | 연결은 됐지만 관제 노드가 파일을 거부함 (디스크, 권한) |

### 점검

```shell
uv run kisa-secmatch --uploads /srv/kisa-upload --notify --no-open
```

- `kisa-이름` 폴더마다 `in/kisa-sec-inventory.tsv`를 읽습니다. 결과의 서버 이름은 관제 노드가 정한 VM 이름이고, 수집 결과 안의 컴퓨터 이름은 함께 보여 주기만 합니다.
- 등록한 지 하루가 지났는데 결과가 없거나, 읽을 권한이 없거나, 10MB보다 크거나 형식이 틀린 파일은 "읽지 못한 수집 결과"로 알립니다. 등록이 틀려 한 번도 올라오지 않은 VM이 조용히 빠지지 않게 합니다.
- 3일 넘게 새 결과가 올라오지 않거나, 업로드 폴더에 다른 파일이 생기면 알립니다. 업로드 계정은 파일 시각을 바꿀 수 없어 파일 시각을 업로드 시각으로 믿습니다.
- 같은 VM 이름으로 올라온 결과의 컴퓨터 이름이 지난 알림 때와 다르면 알립니다(업로드 키를 다른 컴퓨터에 옮긴 경우).
- `--inventory`와 함께 쓸 수 있습니다.

### 관제 노드에서 바뀌는 것

| | Linux | Windows |
|---|---|---|
| 계정 | VM마다 `kisa-이름`: 시스템 계정, 셸 없음, 비밀번호 로그인 불가(잠그지 않음), 비밀번호 사용 기간 없음 | VM마다 로컬 계정: 아무도 모르는 임의 비밀번호(저장하지 않음), 사용 기간 없음 |
| 그룹 | `kisa-upload`(업로드 계정), `kisa-read`(점검 계정이 읽음. 넣은 뒤 다시 로그인해야 함) | `kisa-upload`. 점검 계정에는 폴더 읽기 권한을 직접 줌 |
| 폴더 | `/srv/kisa-upload/kisa-이름/in` | `C:\ProgramData\kisa-upload\kisa-이름\in` |
| 공개키 | `/etc/ssh/kisa-upload/kisa-이름` (`restrict,from="IP"`) | `C:\ProgramData\ssh\kisa-upload\kisa-이름` |
| sshd 설정 | `sshd_config.d/00-kisa-upload.conf`(Include가 없는 Rocky 8 등은 `sshd_config` 끝)의 `Match Group kisa-upload`. 적용 전에 `sshd -t`로 확인하고, 틀리면 되돌림 | OpenSSH 서버를 설치하고 `sshd_config` 끝에 같은 Match 블록을 둠 |
| 그 밖 | 다른 설정 때문에 가둠이나 SFTP 전용이 빠지지 않았는지 등록할 때 계정마다 확인하고, 확인한 뒤에 공개키를 둠 | sshd를 이 용도로 새로 켰으면(설치되지 않았거나 한 번도 켜지 않은 상태) 업로드 계정만 로그인하게 하고(`AllowGroups`, 비밀번호 로그인 끔), 방화벽은 등록한 VM 주소만 받게 함. 이미 쓰던 sshd면 바꾸지 않고 알리기만 함. sshd가 새 설정을 거부하면 되돌림 |

`upload remove 이름`은 계정과 공개키를 지우고, 올라온 파일은 `removed` 폴더로 옮깁니다. Windows는 방금 SSH로 접속한 계정의 사용자 프로필을 sshd가 잡고 있으면 프로필 폴더(`C:\Users\kisa-이름`)가 남을 수 있습니다. 다른 SSH 접속이 끊기지 않게 sshd를 재시작하지 않고 알리기만 하므로, 나중에 시스템 속성의 사용자 프로필에서 지우세요. 계정 생성처럼 시스템을 바꾸는 일이라 모두 스크립트로 보여 주고, 실행은 관리자가 합니다.

- VM에서 관제 노드로 TCP 22번 연결이 되어야 합니다. 관제 노드의 방화벽(Linux의 ufw, firewalld 등)은 직접 여세요.
- 관제 노드가 보는 VM 주소가 VM의 IP와 다르면(NAT) 거부됩니다. 관제 노드의 sshd 기록에서 접속 주소를 확인해 목록의 주소를 고치세요. 여러 VM이 주소 하나를 함께 쓰면 대역(`10.1.2.0/24`)으로 적습니다.
- 디스크를 채우는 것은 sshd 설정만으로 막지 못합니다. `/srv/kisa-upload`를 별도 파일시스템에 두거나 업로드 계정에 디스크 할당량(quota)을 거세요. 루트 파일시스템에 있으면 준비 스크립트가 알립니다. Windows는 FSRM 할당량이나 별도 드라이브를 쓰세요.
- 주소는 IP 하나나 대역만 받습니다. 대역은 IPv4 /16, IPv6 /48보다 넓을 수 없습니다. IPv6의 `%`(scope id)는 받지 않습니다.
- 같은 이름의 계정(예: `kisa-admin`)이 이미 있고 이 도구가 만든 것이 아니면 등록과 삭제를 거부합니다.
- Rocky 관제 노드의 SELinux에서 쓰기가 되는지는 컨테이너로 시험할 수 없어 확인하지 못했습니다.
- 업로드 키(`upload_key`), VM 목록(`vms*.txt`), `known_hosts`는 저장소에 올라가지 않게 `.gitignore`와 pre-commit 검사가 막습니다. 만든 스크립트에도 표식을 넣어 커밋을 막습니다. 예시 목록에는 문서용 주소(192.0.2.0/24 등)만 넣을 수 있습니다.

## 결과 읽는 법

| 판정 | 뜻 |
|---|---|
| 업데이트 필요 | 설치한 버전이 취약한 범위에 있음 |
| 수정 버전이 아직 없음 | Linux 배포판이 아직 고치지 않음. Ubuntu는 영향을 조사하고 있는 것도 포함 |
| 확인 필요 | 자료가 없거나, 해석하지 못했거나, 서로 달라 판정하지 못함. **안전하다는 뜻이 아님** |
| 비교하지 못한 프로그램 | 이름 대응표에 없어 확인하지 않음. **안전하다는 뜻이 아님** |

Windows에서 비교하는 제품은 다음과 같습니다.

- **Microsoft:** Windows 10, Windows 11, Windows Server, Microsoft 365 앱(Office), Edge, Visual Studio Code, .NET Framework, WSL, OneDrive
- **그 밖의 제품:** Node.js, Java SE, 한컴오피스 2022, Python, Go, Git, Google Chrome

지원이 끝난 Windows는 새 취약점이 자료에 나오지 않아 "영향 없음"만 남습니다. 가장 최근 Microsoft 자료에 이 Windows가 없거나, 수정이 다른 Windows의 20%도 되지 않으면 "지원이 끝났을 수 있음"으로 알립니다. 같은 버전이라도 Enterprise가 지원 중이면 자료에 수정이 계속 나오므로, Home과 Pro는 Microsoft의 [서비스 정책](https://learn.microsoft.com/lifecycle/faq/windows)(Home·Pro 24개월, Enterprise·Education 36개월)으로 지원 기간을 계산합니다. Windows 10의 일반 버전은 연장 지원(ESU)을 받아야 안내한 업데이트를 설치할 수 있고, LTSC는 연장 지원 없이 받습니다.

Office는 Windows 11과 10의 Microsoft 365 앱만 비교합니다. Office LTSC, 2024, 2021 같은 영구 라이선스 제품은 "확인 필요"로 표시합니다.

제품별로 비교한 취약점 수는 결과 화면에 표시합니다. Microsoft가 아닌 제품은 [products.toml](src/kisa_secmatch/data/products.toml)에 추가할 수 있습니다.

## 외부로 보내는 것

설치 목록과 컴퓨터 이름은 보내지 않습니다. 취약점 자료를 받아 관제 노드 안에서 비교합니다. Grype도 취약점 자료를 받기만 하고, 패키지 목록은 관제 노드 안에서 비교합니다. 다만 관련된 CVE 번호를 하나씩 조회하므로, 자료를 제공하는 서버는 조회한 번호로 어떤 제품의 대략 어떤 버전을 쓰는지 짐작할 수 있습니다.

`data/` 폴더에는 설치 목록과 취약점 결과, 알림 설정과 보낸 메일이 있으므로 공유하지 마세요. 알림 메일에는 서버 이름과 취약점이 들어 있으므로 허용한 도메인의 주소로만 보냅니다.

## 개발

개발 규칙은 [CONTRIBUTING.md](CONTRIBUTING.md), 수집 결과 형식은 [INVENTORY-FORMAT.md](shared/INVENTORY-FORMAT.md)에 있습니다.

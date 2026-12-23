# KISA-secmatch

KISA 보안공지에 나온 취약점이 내 컴퓨터에 설치된 소프트웨어에 있는지 확인하고, 업데이트할 버전을 알려 주는 도구입니다.

> **KISA(한국인터넷진흥원)와 관련 없는 비공식 도구입니다.** 결과는 참고용이며, 조치 전에 제조사 공지를 확인하세요.

| 하려는 일 | 볼 곳 |
|---|---|
| 이 컴퓨터 한 대만 점검 | [빠른 시작](#빠른-시작) |
| Linux 서버를 점검 | [서버 한 대](#서버-한-대), [guide/linux.md](guide/linux.md) |
| 서버와 PC 여러 대를 한 화면에 | [여러 대](#여러-대) |
| 실제 서버에 처음 적용 | [guide/deploy.md](guide/deploy.md) (순서대로 따라 하는 점검표) |
| 새 버전으로 올리기 | [guide/update.md](guide/update.md), [변경 기록](CHANGELOG.md) |
| VM이 매일 스스로 결과를 올리게 | [VM이 결과를 올리게 하기](#vm이-결과를-올리게-하기), [guide/upload.md](guide/upload.md) |
| 새 취약점을 메일로 받기 | [알림](#알림), [guide/notify.md](guide/notify.md) |
| 결과 화면의 판정 뜻 | [결과 읽는 법](#결과-읽는-법), [guide/results.md](guide/results.md) |
| 코드를 읽거나 고치기 | [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md) |

## 지금 되는 것

- 이 도구를 돌리는 컴퓨터(관제 노드)는 Windows와 Linux 어느 쪽이든 됩니다. 관제 노드는 자기 자신을 점검하고, 다른 컴퓨터에서 만든 수집 결과도 점검합니다.
- Windows PC의 설치 목록과 Windows 빌드 번호를 읽습니다. 관리자 권한이 필요 없습니다.
- KISA 보안공지와 KNVD에 나온 취약점을 CVE 원본과 대조해 판정합니다. Windows 자체는 Microsoft 보안 업데이트 자료와 비교합니다.
- Ubuntu, Debian, Rocky 서버에서 수집한 패키지 목록도 같은 방식으로 점검합니다. 확인한 OS와 버전은 [지원 OS](#지원-os)에 있습니다.
- 여러 대의 수집 결과를 한 번에 점검해 한 화면에 모읍니다.
- VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다. 보내는 쪽과 관제 노드 모두 Linux와 Windows를 지원합니다.
- 결과를 HTML 파일로 만듭니다.
- 정기 점검에서 새로 생긴 취약점을 등록한 주소로 메일로 알립니다.

## 구조

```text
[보내는 쪽: VM, PC]
  kisa-sec-send        10분마다 실행, 하루 한 번 보냄
  kisa-sec-collect     설치 목록 수집 (send가 부름)
        |
        |  SFTP
        v
[관제 노드]
  업로드 폴더          VM마다 계정 하나
        |
        v
  kisa-secmatch 점검   읽기 -> 받기 -> 판정 (자기 자신도 점검)
        ^
        |  받기
        +---- [바깥] KISA 공지, KNVD, CVE 원본, Microsoft 자료, Grype 자료
        |
        v
  report.html          결과 화면, 실행 기록
  알림 (--notify)  ---> [바깥] 메일 서버 (SMTP)
```

- 관제 노드는 VM에 접속하지 않습니다. VM에 들어갈 열쇠도 갖지 않습니다.
- VM은 한국 시각 08:00 뒤 하루 한 번 올리기만 합니다. 올리는 스크립트가 수집 스크립트를 부릅니다.
- 판정은 관제 노드에서만 합니다. 직접 옮긴 수집 결과는 `--inventory`로 읽습니다.
- 바깥으로 나가는 것은 취약점 자료와 Grype를 받는 요청(조회하는 CVE 번호 포함), 그리고 알림 메일입니다. 설치 목록은 나가지 않습니다.
- 09:00 정기 점검은 스스로 돌지 않습니다. `notify schedule`이 보여 주는 대로 직접 등록합니다.

코드가 어떻게 나뉘어 있는지는 [ARCHITECTURE.md](ARCHITECTURE.md)에 있습니다.

## 빠른 시작

[uv](https://docs.astral.sh/uv/)가 필요합니다. Python 3.12가 없으면 uv가 받아 옵니다(Ubuntu 22.04의 기본 Python은 3.10입니다).

```shell
git clone https://github.com/SW0000J/KISA-secmatch.git
cd KISA-secmatch
uv run kisa-secmatch
```

Linux에서는 첫 실행에 `--install-grype`를 붙입니다. 판정 도구(Grype, 약 32MB)를 받아 확인한 뒤 바로 점검합니다. 붙이지 않으면 종료 코드 4로 멈춥니다.

```shell
uv run kisa-secmatch --install-grype
```

- `--inventory` 없이 실행하면 이 컴퓨터를 수집해 점검합니다. Windows는 PowerShell 수집 스크립트를, Linux는 sh 수집 스크립트를 씁니다(둘 다 관리자 권한이 필요 없음).
- 처음에는 공지를 1초에 한 건씩 받으므로 몇 분 걸립니다. 다음부터는 받은 자료를 다시 씁니다.
- 결과는 `data/report.html`에 저장됩니다. 실행할 때마다 화면 출력과 종료 코드가 `data/logs/날짜.log`에 남습니다(30일 보관). 정기 실행처럼 화면이 없을 때 이 기록으로 원인을 확인합니다.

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


- **보내기:** 관제 노드에 SFTP로 올립니다. **예약 실행:** 로그아웃하거나 재부팅해도 10분마다 스스로 돕니다. 자세한 것은 [VM이 결과를 올리게 하기](guide/upload.md)에 있습니다.
- Rocky 9 관제 노드는 SELinux가 켜진 실제 가상 머신에서, CentOS 7의 예약 실행은 실제 systemd(219)가 도는 가상 머신에서도 확인했습니다. 나머지는 컨테이너와 GitHub의 머신에서 확인했습니다.
- CentOS 7, Debian 11은 지원이 끝났고, Ubuntu 20.04는 무료 지원이 끝났습니다. 보내기와 점검은 되지만 새 취약점의 수정이 배포판 자료에 나오지 않을 수 있으니 업그레이드를 계획하세요.
- 그 밖의 OS(openSUSE, Alpine, CentOS 6, Windows Server 2016 등)는 지원하지 않습니다. openSUSE와 Alpine은 수집할 때 알리고 멈춥니다.

## 쓰는 법

기능별 사용법입니다. 관제 노드와 VM 여러 대에 처음 적용한다면 [guide/deploy.md](guide/deploy.md)의 순서를 따르세요. 단계마다 확인할 것과 되돌리는 방법이 있습니다.

### 서버 한 대

서버에서 패키지 목록을 파일로 저장합니다. root 권한과 추가 설치가 필요 없습니다.

```shell
sh kisa-sec-collect.sh server.tsv
```

스크립트는 [collector/linux](collector/linux/kisa-sec-collect.sh)에 있습니다. 만든 파일을 관제 노드로 옮겨 점검합니다.

```shell
uv run kisa-secmatch --inventory server.tsv --install-grype
```

Grype를 받는 방법과 크기, 배포판마다 판정이 어떻게 다른지는 [guide/linux.md](guide/linux.md)에 있습니다.

### 여러 대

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

**비밀번호는 설정 파일에 넣지 않습니다.** `--data` 폴더의 `smtp.secret` 파일 첫 줄이나 환경 변수 `KISA_SECMATCH_SMTP_PASSWORD`로 직접 넣습니다.

비밀번호 넣는 법, 메일을 보내는 때, 정기 점검 등록, 보내지 못했을 때는 [guide/notify.md](guide/notify.md)에 있습니다.

### VM이 결과를 올리게 하기

VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다. 관제 노드는 VM에 접속하지 않고, VM에 들어갈 열쇠도 갖지 않습니다.

- VM마다 관제 노드에 업로드 전용 계정(`kisa-이름`)이 있습니다. 셸이 없고, 공개키로만 로그인하며, 키는 그 VM의 IP에서만 통합니다.
- 업로드 계정은 자기 폴더의 `in/`에 파일을 쓰고 이름을 바꾸는 것만 할 수 있습니다. 목록 보기, 읽기, 지우기, 링크 만들기, 시각 바꾸기는 막습니다. 다른 VM의 폴더는 보이지 않습니다.
- VM은 처음 접속할 때 묻지 않고, 관제 노드에서 받은 호스트 키와 맞을 때만 보냅니다.
- 도구는 관제 노드와 VM에서 실행할 명령과 스크립트를 보여 주기만 합니다. 시스템은 내용을 확인한 뒤 직접 바꿉니다.

| 순서 | 어디서 | 하는 일 |
|---|---|---|
| 1 | 관제 노드 | `upload server`가 만든 준비 스크립트를 확인하고 관리자 권한으로 실행 (처음 한 번) |
| 2 | 관제 노드 | `upload hostkey --host 관제노드IP`로 VM에서 실행할 명령 보기 |
| 3 | VM마다 | 스크립트 두 개를 복사하고 그 명령을 실행. 등록할 줄 하나가 출력됨 |
| 4 | 관제 노드 | 출력된 줄을 목록 파일에 모아 `upload add`로 등록 |

그 뒤에는 `--uploads`로 올라온 결과를 점검합니다.

```shell
uv run kisa-secmatch --uploads /srv/kisa-upload --notify --no-open
```

명령 전체, 보내는 때와 재시도, 관제 노드에서 바뀌는 것은 [guide/upload.md](guide/upload.md)에 있습니다.

## 명령 옵션과 종료 코드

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

## 결과 읽는 법

| 판정 | 뜻 |
|---|---|
| 업데이트 필요 | 설치한 버전이 취약한 범위에 있음 |
| 수정 버전이 아직 없음 | Linux 배포판이 아직 고치지 않음. Ubuntu는 영향을 조사하고 있는 것도 포함 |
| 확인 필요 | 자료가 없거나, 해석하지 못했거나, 서로 달라 판정하지 못함. **안전하다는 뜻이 아님** |
| 비교하지 못한 프로그램 | 이름 대응표에 없어 확인하지 않음. **안전하다는 뜻이 아님** |

Windows에서 비교하는 제품과 지원이 끝난 Windows의 처리는 [guide/results.md](guide/results.md)에 있습니다.

## 하지 않는 것

- **최근 90일의 KISA 공지와 KNVD에 없는 취약점은 점검하지 않습니다.** 결과가 없어도 안전하다는 뜻이 아닙니다. 자동 보안 업데이트를 함께 켜 두세요.
- KISA와 관련 없는 비공식 도구입니다. 조치 전에 제조사 공지를 확인하세요.
- 공식 자료와 대조하지 않은 배포판(Oracle Linux, Amazon Linux, CentOS 등)은 버전을 비교하지 않고 "확인 필요"로 표시합니다.
- 배포판이 아닌 곳(nginx.org, PPA, EPEL 등)에서 받은 패키지는 버전을 비교하지 못합니다.
- 관제 노드가 VM에 접속해 수집하거나 업데이트를 대신 설치하지 않습니다.
- 관제 노드의 시스템 설정을 스스로 바꾸지 않습니다. 계정 생성, sshd 설정, 정기 점검 등록은 스크립트와 명령을 보여 주고 실행은 사람이 합니다. 보내는 쪽의 `--setup`만 그 계정의 키와 예약 실행을 직접 만듭니다.

## 외부로 보내는 것

설치 목록과 컴퓨터 이름은 보내지 않습니다. 취약점 자료를 받아 관제 노드 안에서 비교합니다. Grype도 취약점 자료를 받기만 하고, 패키지 목록은 관제 노드 안에서 비교합니다. 다만 관련된 CVE 번호를 하나씩 조회하므로, 자료를 제공하는 서버는 조회한 번호로 어떤 제품의 대략 어떤 버전을 쓰는지 짐작할 수 있습니다.

`data/` 폴더에는 설치 목록과 취약점 결과, 알림 설정과 보낸 메일이 있으므로 공유하지 마세요. 알림 메일에는 서버 이름과 취약점이 들어 있으므로 허용한 도메인의 주소로만 보냅니다.

## 문서와 개발

| 문서 | 내용 |
|---|---|
| [guide/deploy.md](guide/deploy.md) | 실제 서버에 적용하는 순서, 단계별 확인, 되돌리기 |
| [guide/update.md](guide/update.md) | 새 버전으로 올리는 순서, 버전 확인, 되돌리기 |
| [CHANGELOG.md](CHANGELOG.md) | 버전마다 바뀐 것과 업데이트할 때 할 일 |
| [guide/linux.md](guide/linux.md) | Linux 서버 점검, Grype, 배포판별 판정 |
| [guide/upload.md](guide/upload.md) | VM이 결과를 올리게 하는 순서, 재시도, 관제 노드에서 바뀌는 것 |
| [guide/notify.md](guide/notify.md) | 메일 설정, 메일을 보내는 때, 정기 점검 등록 |
| [guide/results.md](guide/results.md) | 판정의 뜻, 비교하는 제품 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 코드 구조, 파일 간 의존 관계, 호출 순서 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 개발 규칙 |
| [shared/INVENTORY-FORMAT.md](shared/INVENTORY-FORMAT.md) | 수집 결과 형식 |

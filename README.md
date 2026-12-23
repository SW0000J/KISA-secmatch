# KISA-secmatch

KISA 보안공지에 나온 취약점이 내 컴퓨터에 설치된 소프트웨어에 있는지 확인하고, 업데이트할 버전을 알려 주는 도구입니다.

> **KISA(한국인터넷진흥원)와 관련 없는 비공식 도구입니다.** 결과는 참고용이며, 조치 전에 제조사 공지를 확인하세요.

<p align="center"><img src="guide/images/overview.svg" alt="VM과 PC가 설치 목록을 관제 노드에 SFTP로 올리고, 관제 노드의 kisa-secmatch가 취약점 자료를 받아 판정한 뒤 결과 화면을 만들고 메일로 알리는 구조" width="760"></p>

- **VM은 올리기만 합니다.** 관제 노드는 VM에 접속하지 않고, VM에 들어갈 열쇠도 갖지 않습니다.
- **판정은 관제 노드에서만 합니다.** 설치 목록은 바깥으로 나가지 않습니다.
- **정기 점검은 사람이 등록합니다.** VM은 스스로 올리지만, 관제 노드의 09:00 점검은 `notify schedule`이 보여 주는 대로 직접 등록합니다.

파란 상자가 이 저장소의 실행 파일입니다. 컴퓨터 사이의 화살표는 연결을 시작하는 쪽에서 나갑니다. 관제 노드에서 VM으로 가는 화살표는 없습니다.

## 주요 기능

- **KISA 공지 기준 판정:** KISA 보안공지와 KNVD에 나온 취약점을 CVE 원본, Microsoft 자료, 배포판 자료와 대조합니다.
- **Windows와 Linux:** Windows PC·서버와 Ubuntu, Debian, Rocky 등 Linux 서버를 관리자 권한 없이 수집합니다.
- **여러 대를 한 화면에:** 수집 결과 여러 개를 한 번에 점검해 서버별 요약과 함께 HTML 파일로 만듭니다.
- **스스로 올리는 VM:** VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다.
- **메일 알림:** 정기 점검에서 지난 알림 뒤 새로 생긴 취약점을 알립니다.
- **보여 주고 사람이 실행:** 관제 노드의 계정과 sshd 설정은 스크립트로 보여 주고, 실행은 관리자가 합니다.

## 빠른 시작

[uv](https://docs.astral.sh/uv/)가 필요합니다. Python 3.12가 없으면 uv가 받아 옵니다.

```shell
git clone https://github.com/SW0000J/KISA-secmatch.git
cd KISA-secmatch
uv run kisa-secmatch
```

이 컴퓨터를 수집해 점검하고 결과 화면(`data/report.html`)을 엽니다. 처음에는 자료를 받느라 몇 분 걸립니다.

Linux에서는 첫 실행에 위 명령 대신 아래를 씁니다. 판정 도구(Grype, 약 32MB)를 받아 확인한 뒤 바로 점검합니다. 붙이지 않으면 안내와 함께 종료 코드 4로 멈춥니다.

```shell
uv run kisa-secmatch --install-grype
```

## 쓰는 법

**관제 노드와 VM 여러 대에 처음 적용한다면 [guide/deploy.md](guide/deploy.md)를 위에서부터 따르세요.** 단계마다 확인할 것과 되돌리는 방법이 있습니다.

| 하려는 일 | 시작하는 명령 | 자세히 |
|---|---|---|
| 이 컴퓨터 점검 | `uv run kisa-secmatch` | [guide/cli.md](guide/cli.md) |
| Linux 서버 한 대 | 서버에서 `sh kisa-sec-collect.sh server.tsv` | [guide/linux.md](guide/linux.md) |
| 수집 결과 파일 점검 | `uv run kisa-secmatch --inventory server.tsv` | [guide/cli.md](guide/cli.md) |
| 여러 대를 한 화면에 | `uv run kisa-secmatch --inventory servers` | [guide/cli.md](guide/cli.md) |
| VM이 매일 올리게 | 관제 노드에서 `upload server` | [guide/upload.md](guide/upload.md) |
| 메일로 알림 받기 | `notify setup` | [guide/notify.md](guide/notify.md) |
| 새 버전으로 올리기 | `uv run kisa-secmatch --version` | [guide/update.md](guide/update.md) |

## 결과 화면

| 판정 | 뜻 |
|---|---|
| 업데이트 필요 | 설치한 버전이 취약한 범위에 있음. 올릴 버전을 함께 보여 줌 |
| 수정 버전이 아직 없음 | Linux 배포판이 아직 고치지 않음 |
| 확인 필요 | 판정하지 못함. **안전하다는 뜻이 아님** |
| 비교하지 못한 프로그램 | 이름 대응표에 없어 확인하지 않음. **안전하다는 뜻이 아님** |

자세한 뜻과 비교하는 제품은 [guide/results.md](guide/results.md)에 있습니다.

## 지원 OS

| OS | 보내는 쪽 | 관제 노드 |
|---|---|---|
| Ubuntu 20.04, 22.04, 24.04 | ✅ | ✅ 24.04 |
| Debian 11, 12, 13 | ✅ | ✅ 13 |
| Rocky 8, 9, 10 | ✅ | ✅ 8, 9 |
| AlmaLinux 9, Oracle Linux 9, CentOS Stream 9 | ✅ | 미시험 |
| CentOS 7 | ✅ (cron) | 지원 안 함 |
| Windows Server 2022, 2025 | ✅ | ✅ |
| Windows 11 | ✅ 수집과 보내기 | 미시험 |

- ✅는 자동 시험이나 실제 실행으로 확인한 것입니다. 보내는 쪽은 수집, 보내기, 예약 실행을 뜻합니다.
- Ubuntu 20.04, Debian 11, CentOS 7은 배포판의 무료 지원이 끝났습니다. 보내기와 점검은 되지만 업그레이드를 계획하세요.
- 판정 방법까지 넣은 전체 표와 확인한 방법은 [guide/os.md](guide/os.md)에 있습니다.

## 하지 않는 것

- **최근 90일의 KISA 공지와 KNVD에 없는 취약점은 점검하지 않습니다.** 결과가 없어도 안전하다는 뜻이 아닙니다. 자동 보안 업데이트를 함께 켜 두세요.
- 공식 자료와 대조하지 않은 배포판(Oracle Linux, Amazon Linux, CentOS 등)은 버전을 비교하지 않고 "확인 필요"로 표시합니다.
- 배포판이 아닌 곳(nginx.org, PPA, EPEL 등)에서 받은 패키지는 버전을 비교하지 못합니다.
- 관제 노드가 VM에 접속해 수집하거나 업데이트를 대신 설치하지 않습니다.
- 관제 노드의 시스템 설정을 스스로 바꾸지 않습니다. 계정 생성, sshd 설정, 정기 점검 등록은 스크립트와 명령을 보여 주고 실행은 사람이 합니다. 보내는 쪽의 `--setup`만 그 계정의 키와 예약 실행을 직접 만듭니다.

## 외부로 보내는 것

- **보내지 않는 것:** 설치 목록과 컴퓨터 이름. 취약점 자료를 받아 관제 노드 안에서 비교합니다. Grype도 자료를 받기만 합니다.
- **알 수 있는 것:** 관련된 CVE 번호를 하나씩 조회하므로, 자료를 제공하는 서버는 조회한 번호로 어떤 제품의 대략 어떤 버전을 쓰는지 짐작할 수 있습니다.
- **알림 메일:** 서버 이름과 취약점이 들어 있어 허용한 도메인의 주소로만 보냅니다.
- **`data/` 폴더:** 설치 목록, 취약점 결과, 알림 설정과 보낸 메일이 있으므로 공유하지 마세요.

## 문서

| 문서 | 내용 |
|---|---|
| [guide/deploy.md](guide/deploy.md) | 실제 서버에 적용하는 순서, 단계별 확인, 되돌리기 |
| [guide/update.md](guide/update.md) | 새 버전으로 올리는 순서, 버전 확인, 되돌리기 |
| [guide/cli.md](guide/cli.md) | 옵션, 종료 코드, 여러 대 점검 |
| [guide/os.md](guide/os.md) | 지원 OS 전체 표, 확인한 방법 |
| [guide/linux.md](guide/linux.md) | Linux 서버 점검, Grype, 배포판별 판정 |
| [guide/upload.md](guide/upload.md) | VM이 결과를 올리게 하는 순서, 재시도, 관제 노드에서 바뀌는 것 |
| [guide/notify.md](guide/notify.md) | 메일 설정, 메일을 보내는 때, 정기 점검 등록 |
| [guide/results.md](guide/results.md) | 판정의 뜻, 비교하는 제품 |
| [CHANGELOG.md](CHANGELOG.md) | 버전마다 바뀐 것과 업데이트할 때 할 일 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 코드 구조, 파일 간 의존 관계, 호출 순서 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 개발 규칙 |
| [shared/INVENTORY-FORMAT.md](shared/INVENTORY-FORMAT.md) | 수집 결과 형식 |

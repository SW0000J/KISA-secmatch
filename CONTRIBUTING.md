# 개발 규칙

이 문서는 KISA-secmatch의 Python, 스크립트, 커밋, PR 규칙이다. **[자동]**을 붙인 항목은 ruff, mypy, pre-commit이 검사하고, PR에서는 GitHub Actions가 다시 검사한다. 나머지는 PR에서 직접 확인한다.

## 1. 이름

| 대상 | 이름 |
|---|---|
| GitHub 저장소 | `KISA-secmatch` |
| 패키지, 명령 | `kisa-secmatch` |
| Python 모듈 | `kisa_secmatch` |
| 수집 스크립트 | `kisa-sec-collect.sh`, `kisa-sec-collect.ps1` |
| 보내는 스크립트 | `kisa-sec-send.sh`, `kisa-sec-send.ps1` |

## 2. 개발 환경

- Python 3.12 이상, 패키지 관리는 [uv](https://docs.astral.sh/uv/)를 쓴다.
- 의존성은 `pyproject.toml`에 적고 `uv.lock`도 함께 커밋한다.
- 새 의존성은 PR에 필요한 이유를 적는다. 표준 라이브러리로 충분하면 추가하지 않는다.

```shell
uv sync
uv run pre-commit install
```

`pre-commit install`은 커밋 검사와 함께 push 검사도 설치한다. push 검사는 올릴 커밋마다 알림 설정, 비밀번호, 보낸 메일이 들어 있는지 본다(`scripts/check_private.py`). 이전에 설치했다면 다시 실행한다. `data/`에는 수집 결과, 알림 설정, 비밀번호가 있으므로 커밋하지 않는다.

커밋 전 확인:

```shell
uv run ruff format .
uv run ruff check .
uv run mypy
uv run pytest
```

## 3. Python

코드가 어떻게 나뉘어 있는지는 [ARCHITECTURE.md](ARCHITECTURE.md)에 있다. 모듈은 같은 단이나 아래 단만 가져온다. Python 파일을 더하거나 import를 바꾸면 그 문서의 층 표와 의존 목록도 고친다(`tests/unit/test_architecture.py`가 비교한다). **[자동]**

### 형식과 검사

- 형식은 `ruff format`에 맡긴다. 한 줄은 88칸을 기준으로 한다. **[자동]**
- 검사 규칙은 `E, W, F, I, B, UP, C4, S`를 쓴다. `S`는 보안 검사다. **[자동]**
- 타입은 모든 함수에 적고 `mypy --strict`를 통과한다. **[자동]**
- 검사를 끌 때는 규칙 번호와 이유를 함께 적는다.

```python
subprocess.run(args, check=True)  # noqa: S603 - 고정된 실행 파일과 검증한 인자만 사용
```

### 이름과 언어

- 모듈·함수·변수는 `snake_case`, 클래스는 `PascalCase`, 상수는 `UPPER_SNAKE_CASE`로 쓴다.
- 코드의 이름은 영어, 주석·docstring·화면 문구는 한국어로 쓴다.
- 줄임말은 `cve`, `kev`, `db`처럼 널리 쓰는 것만 허용한다.

### docstring과 주석

- 다른 모듈에서 쓰는 함수와 클래스에는 docstring을 쓴다. 인자 설명이 필요하면 Google 형식을 따른다.
- 주석에는 코드가 하는 일이 아니라 **그렇게 한 이유**를 적는다.

```python
def compare_build(installed: Build, fixed: Build) -> Verdict:
    """설치된 Windows 빌드와 수정 빌드를 비교한다.

    Args:
        installed: 수집한 빌드.
        fixed: MSRC의 수정 빌드. 일반 업데이트와 핫패치를 구분한 값이어야 한다.

    Returns:
        판정 결과. 빌드 계열이 다르면 확인 필요.
    """
```

### 이 프로젝트의 필수 규칙

1. **"영향 없음"은 근거가 있을 때만 반환한다.** 해석 실패, 자료 없음, 예외는 모두 "확인 필요"다.
2. 예외를 조용히 무시하지 않는다. `except Exception: pass`는 쓰지 않는다.
3. `judge/`의 판정 함수는 네트워크, DB, 현재 시각을 직접 읽지 않는다. 필요한 값은 인자로 받는다.
4. 외부 요청은 `httpx`로 보내고 시간 제한을 넣는다. **[자동]**
5. SQL 값은 `?`로 전달한다. 문자열로 이어 붙이지 않는다. **[자동]**
6. 파일을 읽고 쓸 때 `encoding="utf-8"`을 적는다.
7. 시각은 UTC로 저장하고 화면에서만 한국 시간으로 바꾼다.
8. 토큰, 서버 이름, 설치 목록을 로그에 남기지 않는다.

## 4. 셸과 PowerShell

| 항목 | Linux | Windows |
|---|---|---|
| 기준 | POSIX `sh`. bash 전용 문법 금지 | Windows PowerShell 5.1 |
| 검사 | `shellcheck` **[자동]** | PSScriptAnalyzer **[자동]** |
| 들여쓰기 | 2칸 | 4칸 |
| 줄바꿈 | LF | CRLF |

- 변수는 `"$name"`처럼 항상 따옴표로 감싼다.
- 명령마다 실패 여부를 확인한다. 수집에 실패했는데 종료 코드 0으로 끝나면 안 된다.
- `.ps1`에는 ASCII 문자만 쓴다. PowerShell 5.1은 BOM 없는 UTF-8 한글을 잘못 읽는다.
- 받은 값을 명령으로 실행하지 않는다. `eval`, `Invoke-Expression`은 쓰지 않는다.

## 5. 시험

- 시험은 Linux와 Windows Server에서 모두 통과해야 한다. **[자동]**
- 시험은 `pytest`로 작성하고, 파일은 `tests/unit/test_<모듈>.py`에 둔다.
- Linux 수집기와 Grype 판정은 Ubuntu, Debian, Rocky, AlmaLinux, Oracle Linux, Amazon Linux 컨테이너에서 실행해 확인한다. **[자동]** Docker가 있으면 `KISA_SEC_DOCKER=1`을 설정하고 `uv run pytest tests/integration`으로 직접 실행할 수 있다.
- 결과 올리기는 관제 노드(Ubuntu, Debian, Rocky 8)와 VM 13종 컨테이너로 끝까지 확인한다(`KISA_SEC_UPLOAD=1`). 예약 실행은 systemd가 PID 1로 도는 컨테이너 12종에서 일반 계정으로 SSH 로그인해 설정한 뒤, 로그아웃한 상태에서 타이머와 cron이 스스로 보내는지 확인한다(`tests/integration/test_upload_systemd.py`). CentOS 7은 systemd가 컨테이너에서 뜨지 않아 sshd와 crond만 띄워 cron 경로를 본다. 배포판이 많아 `KISA_SEC_SYSTEMD_GROUP=debian|rocky|other`로 묶음 하나만 돌릴 수 있다. [guide/os.md](guide/os.md)의 지원 OS 표와 README의 요약 표는 이 시험들의 결과와 맞춘다. Windows 관제 노드는 시스템 설정을 바꾸므로 GitHub Actions의 일회용 머신(Server 2022, 2025)에서만 확인한다. **[자동]**
- 컨테이너로 볼 수 없는 것(SELinux가 켜진 Rocky 9 관제 노드, CentOS 7의 실제 systemd)은 배포판의 공식 클라우드 이미지를 QEMU로 띄워 확인한다(`tests/vm/`, `KISA_SEC_VM=1`). KVM이 필요해 GitHub Actions의 Linux 머신에서만 돌고, `collector/linux/`나 `src/kisa_secmatch/upload/`가 바뀐 PR과 매주 한 번 돈다(`.github/workflows/vm.yml`). 이미지는 날짜가 붙은 파일 이름과 SHA-256으로 고정한다. **[자동]**
- 그림(`guide/images/*.svg`)은 손으로 고치지 않는다. `scripts/make_figures.py`의 자료를 고치고 `uv run python scripts/make_figures.py`로 다시 만든다. 다시 만든 결과가 저장된 그림과 같은지, 그림에 적힌 파일과 옵션이 실제로 있는지 `tests/unit/test_figures.py`가 확인한다. **[자동]**
- 문서도 시험한다. 문서에 적은 명령, 출력 문구, 링크는 `tests/unit/test_guides.py`가, 구조 문서는 `tests/unit/test_architecture.py`가 실제 코드와 비교한다. 명령이나 문구를 바꾸면 README와 `guide/`도 같은 PR에서 고친다. 어느 문서를 고칠지는 [ARCHITECTURE.md의 "문서"와 "어디를 고치나"](ARCHITECTURE.md#문서)에 있다. **[자동]**
- 함수 이름은 `test_<대상>_<조건>_<결과>` 형식의 영어로 쓴다.
- 버그를 고칠 때는 **고치기 전에 실패하는 시험**을 먼저 추가한다.
- 판정 규칙에는 취약한 버전과 패치한 버전을 각각 1개 이상 넣는다.
- 기본 시험은 인터넷에 접속하지 않는다.
- KISA 공지 원문은 커밋하지 않는다. 같은 구조로 직접 만든 예시를 `tests/fixtures/`에 둔다.

## 6. 커밋

[Conventional Commits](https://www.conventionalcommits.org/) 형식에 설명은 한국어로 쓴다. **[자동]**

```text
<종류>(<범위>): <설명>

<이유와 배경>

<이슈 번호 등>
```

| 종류 | 쓰는 경우 |
|---|---|
| `feat` | 기능 추가 |
| `fix` | 버그 수정 |
| `refactor` | 동작이 같은 구조 변경 |
| `perf` | 속도 개선 |
| `test` | 시험만 변경 |
| `docs` | 문서만 변경 |
| `build` | 의존성, 패키징 |
| `ci` | GitHub Actions |
| `chore` | 그 밖의 관리 작업 |

범위는 `collector`, `feeds`, `judge`, `web`, `db`, `cli`, `deploy` 중 하나를 쓰고, 여러 곳에 걸치면 생략한다.

- 제목은 72자 이내로 쓰고 마침표를 찍지 않는다.
- 제목에는 바뀐 동작을 쓴다. "수정", "코드 변경"만 쓰지 않는다.
- 제목만으로 이유를 알 수 없으면 본문에 적는다.
- 커밋 하나에는 목적 하나만 담는다. 기능과 그 시험은 같은 커밋에 넣는다.
- 호환되지 않는 변경은 `feat!:`처럼 `!`를 붙이고 본문에 `BREAKING CHANGE:`를 적는다.
- 이모지는 쓰지 않는다.
- AI가 작성하거나 크게 고친 커밋에는 본문 끝에 `Co-Authored-By`로 도구 이름을 남긴다.

```text
fix(judge): 다른 브랜치의 수정 버전과 비교하지 않도록 변경

Node.js 24.23.0을 22.24.0과 비교해 "영향 없음"으로 판정했다.
같은 주 버전의 수정 버전이 없으면 "확인 필요"를 반환한다.

Fixes #12
```

| 나쁜 예 | 좋은 예 |
|---|---|
| `fix: 버그 수정` | `fix(collector): 32비트 PowerShell에서 64비트 프로그램 누락 방지` |
| `update` | `feat(feeds): KNVD 보안공지 RSS 수집 추가` |

## 7. 브랜치

- `main`은 항상 실행 가능한 상태로 둔다. 첫 커밋 이후에는 직접 push하지 않는다.
- 작업은 `main`에서 만든 짧은 브랜치에서 한다. `develop` 브랜치는 두지 않는다.
- 이름은 `<종류>/<짧은-영어-설명>`으로 쓴다. 예: `feat/knvd-feed`, `fix/branch-compare`
- 이름만 보고 무엇이 바뀌는지 알 수 있게 PR 제목의 주제와 맞춘다. 예: "점검 대상을 KISA 공지로 한정"은 `feat/limit-scan-to-kisa-notices`. 열린 PR의 브랜치 이름을 바꾸면 PR이 닫히므로 올리기 전에 정한다.
- 병합한 브랜치는 지운다.

## 8. PR

1. PR 제목은 커밋 제목과 같은 형식으로 쓴다. **[자동]**
2. PR 하나에는 목적 하나만 담는다. 바뀐 줄이 400줄을 넘으면 나눌 수 있는지 먼저 본다.
3. 본문에는 바꾼 이유, 바뀐 동작, 확인한 방법을 적는다.
4. **PR마다 보안 검토를 한다.** 아래 항목을 확인하고 결과를 본문의 "보안 확인"에 적는다. 찾은 문제를 고치기 전에는 병합하지 않는다.
5. 병합 전에 검사를 모두 통과하고, 바뀐 내용을 처음부터 다시 읽는다.
6. **Squash and merge**로 병합한다. PR 하나가 `main`의 커밋 하나가 된다.
7. AI의 도움을 받은 변경도 작성자가 내용을 이해하고 책임진다.

### 보안 검토 항목

| 항목 | 확인할 것 |
|---|---|
| 잘못된 안전 판정 | 자료가 비거나 형식이 바뀌었을 때 취약한 제품이 "영향 없음"이 되거나 조용히 빠지지 않는가 |
| 외부 입력 | 공지, API 응답, 수집 결과의 크기와 형식을 확인하는가 |
| 명령과 파일 | 외부 값이 명령, 파일 경로, SQL, HTML에 그대로 들어가지 않는가 |
| 비밀정보 | 토큰, 서버 이름, 설치 목록이 코드, 로그, PR에 없는가 |
| 외부 전송 | 새로 보내는 값이 있으면 README에 적었는가 |
| 의존성 | 새 패키지가 필요한가, 알려진 취약점이 없는가 **[자동]** |
| 코드 취약점 | CodeQL이 찾은 문제가 없는가 **[자동]** |

자동 검사는 잘못된 안전 판정을 찾지 못한다. 첫 번째 항목은 반드시 사람이 시험과 함께 확인한다.

### Grype 버전 올리기

`src/kisa_secmatch/grype.py`의 버전과 해시를 함께 바꾼다. 배포 파일의 해시는 Grype의 `checksums.txt`에서, 프로그램의 해시는 그 파일을 확인한 뒤 풀어서 구한다. 자동으로 올리지 않는다.

## 9. 버전

- [SemVer](https://semver.org/lang/ko/)를 따르고 `0.1.0`부터 시작한다.
- 버전의 기준은 `pyproject.toml`이다. 같은 값을 `src/kisa_secmatch/__init__.py`, 수집·보내는 스크립트 네 개, `shared/examples/`의 예시 세 개, `uv.lock`에도 적는다(VM에는 스크립트만 복사하므로 스크립트가 스스로 버전을 알아야 한다). 모두 같은지 `tests/unit/test_version.py`가 확인한다. **[자동]**
- 1.0.0 전에는 가운데 자리(0.**2**.0)를 운영자가 할 일이 있는 변경(VM의 스크립트를 다시 복사, 수집 결과 형식이나 설정 변경)에, 끝자리(0.1.**1**)를 관제 노드만 올리면 되는 변경에 쓴다.
- 변경 내역은 `CHANGELOG.md`에 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/) 형식으로 직접 쓴다. 커밋 제목을 옮기지 않고, 쓰는 사람에게 무엇이 달라지는지를 적는다. 버전마다 "업데이트할 때"에 VM의 스크립트를 다시 복사해야 하는지, 수집 결과 형식 버전, 받는 가장 낮은 수집 스크립트 버전을 적는다.
- 올리는 순서:
  1. 브랜치에서 `CHANGELOG.md`에 새 버전의 절을 쓴다.
  2. `uv run cz bump --files-only --yes --increment PATCH`(또는 `MINOR`)로 버전을 적어 둔 곳을 모두 고친다. 태그는 만들지 않는다. Windows에서 실행하면 작업 폴더의 `.sh` 파일 줄바꿈이 CRLF로 바뀐다(커밋되는 내용은 LF다). 커밋한 뒤 `git checkout -- collector/linux`로 다시 받거나 Linux에서 실행한다. 그대로 VM에 복사하면 `sh`가 읽지 못한다.
  3. PR 제목을 `bump: version 0.1.0 → 0.1.1` 형식으로 올려 병합한다.
  4. 병합한 뒤 main에서 `git tag -a v0.1.1 -m v0.1.1`, `git push origin v0.1.1`, `gh release create v0.1.1`에 `CHANGELOG.md`의 그 절을 넣는다. PR을 하나의 커밋으로 합쳐 병합하므로 태그는 병합한 뒤에 만든다.
- 첫 버전 `v0.1.0`의 태그와 릴리스는 버전 표시를 넣은 PR을 병합한 뒤 4번과 같은 방법으로 만든다.
- 운영자가 올리는 순서는 [guide/update.md](guide/update.md)에 있다.

## 10. 올리면 안 되는 것

이 저장소는 공개되어 있다. 커밋 전에 `git diff --staged`로 확인한다.

- 서버 이름, IP, 과제명, 실제 설치 목록
- 토큰, 비밀번호, 인증서 개인키 **[일부 자동]**
- KISA 공지 원문
- `docs/` 아래의 개인 문서 **[자동]**

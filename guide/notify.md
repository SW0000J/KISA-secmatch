# 알림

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

- [shared/examples/notify.example.toml](../shared/examples/notify.example.toml): `data/notify.toml`로 복사해 값을 바꾸면 됩니다(`notify setup`으로 만들어도 같음).
- [shared/examples/smtp.secret.example](../shared/examples/smtp.secret.example): `data/smtp.secret`으로 복사해 첫 줄 `CHANGE-ME`를 비밀번호로 바꿉니다. 바꾸지 않으면 거부합니다.

이 두 예시 파일만 저장소에 올라갑니다. 커밋할 때와 push할 때 예시 값(`example.com`, `CHANGE-ME`)만 들어 있는지 검사해, 실제 값이 들어가면 막습니다.

메일 서버와는 암호화 연결만 씁니다. 서버가 STARTTLS를 지원하지 않거나 인증서가 맞지 않으면 로그인하지 않고 보내지 않습니다. 회사 메일 서버가 사내 인증 기관의 인증서를 쓰면 `setup --cafile 인증서파일`로 더합니다(검증을 끄는 방법은 없습니다).

`setup`을 다시 실행해도 `--smtp`를 주지 않으면 메일 서버 설정은 그대로 둡니다. 메일 서버로 보내지 않고 `data/outbox`에 `.eml` 파일로 저장하려면 `--no-smtp`를 줍니다(메일 프로그램으로 열 수 있음).

## 보내지 못했을 때

| 실패 | 하는 일 |
|---|---|
| 일시적인 실패 (연결 끊김, 시간 초과, 메일 서버의 4xx "잠시 후 다시" 응답) | 10초, 60초 뒤 두 번 더 보냄 |
| 다시 해도 안 되는 실패 (비밀번호 오류, 없는 주소, 인증서 문제) | 바로 멈춤 |
| 끝내 보내지 못함 | 알림 기록을 바꾸지 않으므로 다음 실행 때 같은 내용을 다시 보냄 |

끝내 보내지 못하면 메일로 알릴 방법이 없으므로 종료 코드 5와 출력으로만 남습니다. `data/logs/날짜.log`와, 작업 스케줄러의 "마지막 실행 결과"나 `systemctl --user status kisa-secmatch`를 확인하세요.

## 운영 예시: 관제 노드 한 대에서 VM 여러 대

관제 노드는 Windows와 Linux(Ubuntu 등) 어느 쪽이든 됩니다.

1. VM이 매일 관제 노드에 결과를 올리게 합니다([VM이 결과를 올리게 하기](upload.md)). 직접 옮긴다면 VM마다 만든 `.tsv`를 관제 노드의 한 폴더(예: `C:\kisa\servers`, `/srv/kisa/servers`)에 모으고, 같은 VM의 새 파일은 덮어쓰세요(오래된 파일이 남으면 이름이 같은 서버로 알립니다).
2. 관제 노드에서 `notify setup`, `notify probe --login`, `notify add`를 한 번 합니다.
3. `uv run kisa-secmatch notify schedule --uploads /srv/kisa-upload`(직접 모으면 `--inventory 수집결과폴더`)가 이 운영체제에 맞는 등록 방법을 절대 경로로 보여 줍니다. 보여 주기만 하고 등록은 하지 않습니다. 컴퓨터의 시간대와 관계없이 한국 시각 09:00에 돌도록 적습니다.
   - **Windows:** PowerShell의 `Register-ScheduledTask`로 작업 스케줄러에 본인 계정으로 등록합니다. 꺼져 있어 놓친 실행은 켜졌을 때 돕니다. 로그아웃한 동안에도 돌리려면 작업 스케줄러에서 "사용자의 로그온 여부에 관계없이 실행"을 고르세요.
   - **Linux:** systemd 사용자 타이머(권장)로 등록합니다. `Persistent=true`라 꺼져 있어 놓친 실행은 켜졌을 때 돕니다. 로그아웃한 동안에도 돌리려면 `loginctl enable-linger`가 필요합니다. cron도 안내하지만 cron은 놓친 실행을 다시 돌리지 않습니다. 시간대 자료(tzdata)가 없는 최소 설치 서버는 systemd가 `Asia/Seoul`을 읽지 못하므로, 그때는 이 컴퓨터 시각으로 바꿔 적고 알립니다. 등록한 뒤 `systemctl --user list-timers`로 다음 실행 시각을 확인하세요.
   - 정기 실행에는 셸에서 정한 환경 변수가 넘어가지 않습니다. 비밀번호는 환경 변수 대신 `smtp.secret`에 두세요. 사내 프록시가 필요하면 service 파일에 `Environment=HTTPS_PROXY=주소`를 더하세요.
4. 메일은 관제 노드에서만 보냅니다. VM에는 메일 설정이 필요 없습니다.
5. 문제가 생기면 `data/logs/날짜.log`를 봅니다.

## 메일을 보내는 때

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

## 설정과 기록을 두는 곳

설정(`notify.toml`), 비밀번호(`smtp.secret`), 알림 기록(`notify-state.json`), 저장한 메일(`outbox/*.eml`)은 모두 `--data` 폴더에 있습니다. 설정에는 비밀번호를 적는 칸이 없습니다. 저장소에 올라가지 않게 세 가지로 막습니다.

1. `.gitignore`가 제외합니다.
2. pre-commit 검사가 커밋할 때 이름(대소문자 무시)과 파일 안의 표식으로 막고, push할 때는 올릴 커밋을 하나씩 다시 봅니다. 한 커밋에 넣었다가 다음 커밋에서 지워도 공개 이력에는 남기 때문입니다. 직접 clone했다면 `uv run pre-commit install`로 설치하세요.
3. GitHub 검사도 같은 검사를 돌려 병합을 막습니다. 다만 이것은 push한 뒤라 이미 공개된 상태입니다.

다른 사용자가 읽거나 고치지 못하게 하는 방법은 운영체제마다 다릅니다.

| | Linux | Windows |
|---|---|---|
| 파일 권한 | 이 파일들과 결과(`report.html`), 실행 기록(`logs/`)을 본인만 읽고 쓸 수 있게 만듦. 다른 사용자가 고칠 수 있는 설정은 읽지 않음 | 폴더 권한을 따름 |
| `--data` 폴더 | 새로 만들 때 본인만 쓰게 만듦 (이미 있는 폴더의 권한은 바꾸지 않음) | 본인 사용자 폴더 안에 둠 |
| 둘 곳 | 여럿이 쓰는 서버라면 `/srv` 아래보다 본인 홈 폴더 안 | `C:\` 바로 아래처럼 다른 사용자도 고칠 수 있는 곳에 두면 허용 도메인을 바꿀 수 있음 |

실행 기록에도 서버별 취약점과 받는 주소가 들어가므로, 실행마다 머리줄에 표식을 넣어 실수로 커밋해도 pre-commit 검사가 막습니다.

[← README로](../README.md)

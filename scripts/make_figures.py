"""README와 구조 문서에 넣는 그림(SVG)을 만든다.

    uv run python scripts/make_figures.py          # guide/images/ 에 다시 만든다
    uv run python scripts/make_figures.py --check  # 저장된 그림과 같은지만 본다

그림은 손으로 고치지 않는다. 이 파일의 자료를 고치고 다시 만든다. 시험이 저장된 그림과
이 파일의 결과가 같은지, 그림에 적힌 파일과 옵션이 실제로 있는지 확인한다
(tests/unit/test_figures.py).

GitHub는 문서 안의 SVG를 지우므로 파일로 두고 <img>로 넣는다. <img> 안의 SVG는 바깥
글꼴과 스타일을 쓰지 못해, 색과 글꼴을 그림 안에 적는다.
"""

import sys
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

FOLDER = Path(__file__).resolve().parents[1] / "guide" / "images"
WIDTH = 800
# 밝은 화면과 어두운 화면의 색. 어두운 화면은 운영체제의 설정을 따른다.
STYLE = """
text{font-family:"Malgun Gothic","Apple SD Gothic Neo","Noto Sans KR","Noto Sans CJK KR",sans-serif;fill:#0c0f1a}
.bg{fill:#fff}.zone{fill:#eef2ff}.zt{font-weight:700}
.box,.end{fill:#fff;stroke:#8b95b5}.end{stroke-dasharray:4 3}
.file{fill:#dde5ff;stroke:#8b95b5}.main{fill:#1240e0}.hot{fill:#c42a1c}
.main-t,.main-s,.hot-t,.hot-s{fill:#fff}
.box-t,.main-t,.file-t,.hot-t,.end-t{font-weight:700}
.ar{fill:none;stroke:#0c0f1a;stroke-width:1.6}.da{stroke-dasharray:5 4}.hd{fill:#0c0f1a}
.lb{fill:#4a5168;font-weight:500}
@media (prefers-color-scheme: dark){
text{fill:#eef1fb}.bg{fill:#0a0d18}.zone{fill:#131a30}
.box,.end{fill:#1c2541;stroke:#5d6a94}.file{fill:#26345f;stroke:#5d6a94}
.main{fill:#2f5cf5}.hot{fill:#d8463a}
.main-t,.main-s,.hot-t,.hot-s{fill:#fff}
.ar{stroke:#eef1fb}.hd{fill:#eef1fb}.lb{fill:#aab3cf}
}
""".strip()


@dataclass
class Figure:
    """그림 하나. 도형을 차례로 더한 뒤 svg()로 글자를 얻는다."""

    name: str
    title: str
    description: str
    height: int
    parts: list[str] = field(default_factory=list)

    def zone(self, x: int, y: int, width: int, height: int, title: str) -> None:
        """여러 상자를 묶는 구역."""
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="6" class="zone"/>'
            f'<text x="{x + 14}" y="{y + 24}" class="zt" font-size="15">{escape(title)}</text>'
        )

    def box(
        self,
        kind: str,
        x: int,
        y: int,
        width: int,
        height: int,
        *lines: str,
        text_height: int = 0,
    ) -> None:
        """상자 하나. 첫 줄은 굵게, 나머지는 설명이다.

        kind: main(이 저장소의 실행 파일), file(파일과 폴더), box(그 밖),
            hot(조치가 필요한 결과), end(점선).
        text_height: 글을 상자의 위쪽 이 높이 안에 둔다. 아래에 다른 상자를 넣을 때 쓴다.
        """
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="4" class="{kind}"/>'
        )
        middle = x + width / 2
        first = y + (text_height or height) / 2 + 5 - (len(lines) - 1) * 9.5
        for number, line in enumerate(lines):
            style = f"{kind}-t" if number == 0 else f"{kind}-s"
            size = 14 if number == 0 else 13
            self.parts.append(
                f'<text x="{middle:g}" y="{first + number * 19:g}" class="{style}" '
                f'text-anchor="middle" font-size="{size}">{escape(line)}</text>'
            )

    def arrow(self, *points: tuple[int, int], dashed: bool = False) -> None:
        """꺾은선 화살표. 마지막 점에 화살촉을 둔다."""
        path = " ".join(f"{x},{y}" for x, y in points)
        style = "ar da" if dashed else "ar"
        self.parts.append(
            f'<polyline points="{path}" class="{style}" marker-end="url(#head)"/>'
        )

    def label(self, x: int, y: int, text: str, anchor: str = "start") -> None:
        """화살표 옆의 설명."""
        self.parts.append(
            f'<text x="{x}" y="{y}" class="lb" text-anchor="{anchor}" font-size="13">'
            f"{escape(text)}</text>"
        )

    def svg(self) -> str:
        head = (
            '<marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
            'markerHeight="7" orient="auto">'
            '<path d="M0 0L10 5L0 10z" class="hd"/></marker>'
        )
        lines = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {self.height}" '
            f'role="img" aria-labelledby="t d">',
            f'<title id="t">{escape(self.title)}</title>',
            f'<desc id="d">{escape(self.description)}</desc>',
            f"<style>{STYLE}</style>",
            f"<defs>{head}</defs>",
            f'<rect width="{WIDTH}" height="{self.height}" class="bg"/>',
            *self.parts,
            "</svg>",
        ]
        return "\n".join(lines) + "\n"


def overview() -> Figure:
    """전체 구조: 누가 연결을 시작하고, 판정이 어디서 일어나는지."""
    figure = Figure(
        "overview",
        "kisa-secmatch의 전체 구조",
        "VM과 PC의 예약 실행이 kisa-sec-send를 부르고, kisa-sec-send가 "
        "kisa-sec-collect로 설치 목록을 수집해 관제 노드의 업로드 폴더에 SFTP로 올린다. "
        "관제 노드의 kisa-secmatch가 올라온 목록을 읽고, 바깥에서 취약점 자료를 받아 "
        "판정한 뒤, 결과 화면을 만들고 메일로 알린다. 관제 노드에서 VM으로 가는 연결은 "
        "없다.",
        760,
    )
    # 화살표가 가려지지 않게 구역을 먼저 그린다.
    figure.zone(10, 332, 560, 418, "관제 노드")
    senders = [
        (10, "Linux VM", "systemd 타이머 또는 cron", ".sh"),
        (277, "Windows PC와 서버", "작업 스케줄러", ".ps1"),
    ]
    for x, title, scheduler, suffix in senders:
        figure.zone(x, 10, 246, 256, title)
        figure.box("box", x + 20, 46, 206, 50, "예약 실행 (10분마다)", scheduler)
        figure.arrow((x + 123, 96), (x + 123, 114))
        figure.box(
            "main", x + 20, 116, 206, 50,
            f"kisa-sec-send{suffix}", "한국 시각 08:00 뒤 하루 한 번",
        )  # fmt: skip
        figure.arrow((x + 123, 166), (x + 123, 194))
        figure.label(x + 132, 185, "부름")
        figure.box(
            "main", x + 20, 196, 206, 50, f"kisa-sec-collect{suffix}", "설치 목록 수집"
        )
        figure.arrow((x + 123, 266), (x + 123, 364))
        figure.label(x + 132, 302, "SFTP (22번 포트)")
        figure.label(x + 132, 320, "send가 공개키로 올림")
    figure.zone(544, 10, 246, 256, "직접 옮기는 서버")
    figure.box("box", 564, 46, 206, 50, "사람이 직접 실행", "망이 막힌 서버 등")
    figure.arrow((667, 96), (667, 114))
    figure.box("main", 564, 116, 206, 50, "kisa-sec-collect", ".sh 또는 .ps1")
    figure.arrow((667, 166), (667, 194))
    figure.box("file", 564, 196, 206, 50, "수집 결과 파일", "server.tsv 등")
    figure.arrow((667, 266), (667, 468), (552, 468), dashed=True)
    figure.label(676, 302, "파일을 옮겨")
    figure.label(676, 320, "--inventory")

    figure.box(
        "file", 30, 366, 520, 50, "업로드 폴더", "VM마다 계정 하나, 자기 폴더에 쓰기만"
    )
    figure.arrow((290, 416), (290, 448))
    figure.label(300, 437, "--uploads로 읽음")
    figure.box(
        "main", 30, 450, 520, 180,
        "kisa-secmatch", "읽기 → 받기 → 판정 → 결과",
        "자기 자신도 점검. 정기 점검(09:00)은 사람이 등록",
        text_height=88,
    )  # fmt: skip
    figure.box("box", 150, 548, 280, 56, "Grype", "Linux 패키지를 배포판 자료와 비교")
    figure.arrow((290, 630), (290, 668))
    figure.label(300, 654, "저장")
    figure.box(
        "file", 30, 670, 520, 62, "data/", "report.html (결과 화면), logs/, 받은 자료"
    )

    figure.box(
        "box", 624, 486, 166, 96, "취약점 자료",
        "KISA 공지, KNVD, CVE", "Microsoft, Grype", "실제 악용 목록",
    )  # fmt: skip
    figure.arrow((550, 534), (622, 534))
    figure.label(586, 524, "받기", "middle")
    figure.box("box", 624, 592, 166, 56, "메일 서버", "새 취약점 알림")
    figure.arrow((550, 620), (622, 620))
    figure.label(586, 608, "--notify", "middle")
    return figure


def judging() -> Figure:
    """판정: 경로는 셋이고 결과 화면은 하나다."""
    figure = Figure(
        "judging",
        "판정 경로와 결과",
        "scan.py가 설치 목록 한 대와 KISA 공지의 CVE를 받는다. Windows의 목록은 "
        "Microsoft 제품 경로와 일반 프로그램 경로로, Linux의 목록은 Linux 패키지 "
        "경로로 판정한다. 결과는 업데이트 필요, 수정 버전이 아직 없음, 확인 필요, "
        "비교하지 못한 프로그램으로 한 화면에 모으고, 지난 알림 뒤 새로 생긴 것을 "
        "메일로 알린다.",
        520,
    )
    figure.box("file", 10, 10, 380, 56, "설치 목록 한 대", "kisa-sec-inventory.tsv")
    figure.box("file", 410, 10, 380, 56, "KISA 공지와 KNVD의 CVE", "최근 90일")
    figure.arrow((200, 66), (200, 102))
    figure.arrow((600, 66), (600, 102))
    figure.box(
        "main", 10, 104, 780, 40, "scan.py: 한 대씩, 운영체제에 맞는 경로로 판정"
    )
    paths = [
        (10, "Windows 목록", "scan_microsoft.py", "Windows, Office, Edge 등", "Microsoft 자료와 비교"),
        (277, "Windows 목록", "judge/apps.py", "Windows의 일반 프로그램", "CVE 원본 범위와 KISA 표"),
        (544, "Linux 목록", "judge/linux.py", "Ubuntu, Debian, Rocky 패키지", "Grype로 배포판 자료와 비교"),
    ]  # fmt: skip
    for x, source, name, target, method in paths:
        figure.arrow((x + 123, 144), (x + 123, 180))
        figure.label(x + 132, 167, source)
        figure.box("main", x, 182, 246, 100, name, target, method)
        figure.arrow((x + 123, 282), (x + 123, 318))
    figure.zone(10, 320, 780, 112, "결과 화면 (report.html)")
    results = [
        ("hot", "업데이트 필요", "취약한 범위에 있음"),
        ("hot", "수정 버전이 아직 없음", "배포판이 아직 고치지 않음"),
        ("box", "확인 필요", "판정하지 못함"),
        ("end", "비교하지 못한 프로그램", "대응표에 없음"),
    ]
    for number, (kind, name, meaning) in enumerate(results):
        figure.box(kind, 22 + number * 191, 358, 183, 56, name, meaning)
    figure.arrow((170, 432), (170, 468))
    figure.label(182, 456, "지난 알림 뒤 새로 생긴 것")
    figure.box("main", 10, 470, 320, 40, "notify/: 메일 알림")
    return figure


def places() -> Figure:
    """저장소의 폴더가 어디에 놓이는지."""
    figure = Figure(
        "places",
        "저장소의 폴더와 놓이는 곳",
        "collector 폴더의 스크립트는 VM과 PC에 복사해 --setup으로 설치한다. "
        "관제 노드는 저장소 전체를 받아 src 폴더의 프로그램을 uv로 실행한다. 관제 "
        "노드의 시스템 설정은 upload server가 만든 스크립트를 사람이 실행해 바꾼다. "
        "문서와 시험은 따로 설치하지 않는다.",
        424,
    )
    figure.zone(10, 10, 300, 404, "저장소")
    sources = [
        ("main", "collector/linux/", "수집과 보내기 (sh)"),
        ("main", "collector/windows/", "수집과 보내기 (PowerShell)"),
        ("main", "src/kisa_secmatch/", "점검, 알림, 업로드 설정 (Python)"),
        ("box", "guide/, shared/, tests/", "문서, 형식 약속, 시험"),
    ]
    for number, (kind, name, meaning) in enumerate(sources):
        figure.box(kind, 30, 44 + number * 90, 260, 62, name, meaning)
    figure.box(
        "box", 470, 44, 320, 62, "Linux VM (보내는 계정의 홈)",
        "~/.local/share/kisa-secmatch/",
    )  # fmt: skip
    figure.box(
        "box", 470, 134, 320, 62, "Windows PC (보내는 계정)",
        "%LOCALAPPDATA%\\kisa-secmatch\\send",
    )  # fmt: skip
    figure.box(
        "box", 470, 214, 320, 82, "관제 노드",
        "받은 저장소 전체와 data/", "/srv/kisa-upload/ (Linux), sshd 설정",
    )  # fmt: skip
    figure.box("end", 470, 314, 320, 62, "따로 설치하지 않음", "저장소에 함께 있음")
    labels = ["복사 뒤 --setup", "복사 뒤 -Setup", "저장소를 받아 uv run"]
    for number, text in enumerate(labels):
        y = 75 + number * 90
        figure.arrow((290, y), (468, y))
        figure.label(379, y - 8, text, "middle")
    figure.arrow((290, 345), (468, 345), dashed=True)
    return figure


FIGURES = (overview, judging, places)


def render() -> dict[str, str]:
    """파일 이름과 내용."""
    return {
        f"{figure.name}.svg": figure.svg() for figure in (make() for make in FIGURES)
    }


def main(arguments: list[str]) -> int:
    check = "--check" in arguments
    different = []
    for name, text in render().items():
        path = FOLDER / name
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                different.append(name)
        else:
            FOLDER.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"만듦: {path.relative_to(FOLDER.parents[1])}")
    if different:
        print(f"다시 만들어야 하는 그림: {', '.join(different)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

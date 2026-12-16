"""설치 이름과 취약점 자료의 제품 이름을 연결한다."""

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from importlib.resources import files

from kisa_secmatch.inventory import App, Inventory
from kisa_secmatch.versions import Version, parse


@dataclass(frozen=True)
class Product:
    """이름 대응표의 제품 하나."""

    name: str
    installed: str
    publisher: str
    kisa: str
    cve: str
    osv: str = ""
    version_from: str = "version"

    def matches_app(self, app: App) -> bool:
        """설치된 프로그램이 이 제품인지 확인한다."""
        return _full(self.installed, app.name) and _full(self.publisher, app.publisher)

    def matches_kisa(self, name: str) -> bool:
        """KISA 표의 제품 이름이 이 제품인지 확인한다."""
        return _full(self.kisa, name)

    def matches_cve(self, vendor: str, product: str) -> bool:
        """CVE 원본의 제품이 이 제품인지 확인한다."""
        return _full(self.cve, f"{vendor}/{product}")

    def version_text(self, app: App) -> str:
        """제품마다 정해 둔 곳에서 버전 문자열을 읽는다."""
        if self.version_from == "file":
            return app.file_version
        if self.version_from == "name":
            version = re.search(r"\d+(\.\d+)+", app.name)
            return version.group() if version else ""
        return app.version


@dataclass(frozen=True)
class Installed:
    """대응표와 연결된 설치 제품."""

    product: Product
    version_text: str
    version: Version | None


def load_products() -> list[Product]:
    """패키지에 포함된 이름 대응표를 읽는다."""
    path = files("kisa_secmatch") / "data" / "products.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return [Product(**item) for item in data["product"]]


def match_apps(
    inventory: Inventory, products: Iterable[Product]
) -> tuple[list[Installed], list[str]]:
    """설치 목록을 대응표와 연결하고, 연결하지 못한 이름도 돌려준다."""
    found: dict[tuple[str, str], Installed] = {}
    unmapped: set[str] = set()
    products = list(products)
    for app in inventory.apps:
        product = next((p for p in products if p.matches_app(app)), None)
        if product is None:
            unmapped.add(f"{app.name} {app.version}".strip())
            continue
        text = product.version_text(app)
        found[product.name, text] = Installed(product, text, parse(text))
    return list(found.values()), sorted(unmapped, key=str.casefold)


def _full(pattern: str, text: str) -> bool:
    return re.fullmatch(pattern, text.strip(), re.IGNORECASE) is not None

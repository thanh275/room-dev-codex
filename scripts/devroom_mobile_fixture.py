"""Pinned contracts for the exact iOS XCUITest fixture."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping


PROTOCOL = "devroom-native-job-v1"
EXCLUSIVE = "EXCLUSIVE"
IOS_PRODUCTS_PIN_NAME = "IOS_PRODUCTS_PIN.json"
IOS_PRODUCTS_PIN_BYTES = 14684
IOS_PRODUCTS_PIN_SHA256 = (
    "b77d5d8d425ec16971221404205e7917c88882ab4a5713667e643583140a73b4"
)
IOS_PRODUCTS_TREE_SHA256 = (
    "f2e637f9611755f60934d591a9f843a1a88405782a3b1b20d83a90a2b8daea8a"
)
FIXTURE_BUNDLE_ID = "com.phongdevcodex.finaliosxctestfixture"
RUNNER_BUNDLE_ID = (
    "com.phongdevcodex.finaliosxctestfixture.uitests.xctrunner"
)
XCTESTRUN_NAME = (
    "DevRoomXCTestFixture_FixturePlan_iphonesimulator26.5-arm64-x86_64.xctestrun"
)
XCTESTRUN_BYTES = 7575
XCTESTRUN_SHA256 = (
    "82f54fd388a409e7e433f95dc78c4493f85b99649bd103176b9418dd66e7aa7b"
)
TEST_BUNDLE = "DevRoomXCTestFixtureUITests"
TEST_CLASS = "FixtureUITests"
TAP_CASE = "testTapMarkerAndScreenshot"
LANDSCAPE_CASE = "testLandscapeOrientationAndScreenshot"
MAX_XCODEBUILD_SECONDS = 300
MAX_XCRESULT_SECONDS = 60
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
BUNDLE_ID_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\Z"
)


class MobileFixtureError(RuntimeError):
    """The exact mobile fixture contract is missing or changed."""


@dataclass(frozen=True)
class IOSSimulatorTarget:
    key: str
    device_name: str | None
    runtime_identifier: str
    udid: str
    lab_environment: str

    @property
    def claim(self) -> str:
        return f"lab:environment:{self.lab_environment}"


IOS_IPAD_TARGET = IOSSimulatorTarget(
    key="ipad",
    device_name=None,
    runtime_identifier="com.apple.CoreSimulator.SimRuntime.iOS-26-5",
    udid="00000005-1234-4ABC-8000-000000000005",
    lab_environment="ios-sim-00000005-1234-4abc-8000-000000000005",
)
IOS_IPHONE_TARGET = IOSSimulatorTarget(
    key="iphone",
    device_name="iPhone 17 Pro Max",
    runtime_identifier="com.apple.CoreSimulator.SimRuntime.iOS-26-5",
    udid="00000004-1234-4ABC-8000-000000000004",
    lab_environment="ios-sim-00000004-1234-4abc-8000-000000000004",
)


@dataclass(frozen=True)
class XCTestRecipe:
    recipe_id: str
    target: IOSSimulatorTarget
    case: str
    label: str
    isolated_landscape: bool = False

    @property
    def case_identifier(self) -> str:
        return f"{TEST_BUNDLE}/{TEST_CLASS}/{self.case}"

    def matches_result_identifier(self, value: Any) -> bool:
        return isinstance(value, str) and value.removesuffix("()") in (
            self.case_identifier,
            f"{TEST_CLASS}/{self.case}",
        )


IOS_XCUITEST_RECIPES: Mapping[str, XCTestRecipe] = {
    "macos-ios-xcuitest-ipad-tap-v1": XCTestRecipe(
        recipe_id="macos-ios-xcuitest-ipad-tap-v1",
        target=IOS_IPAD_TARGET,
        case=TAP_CASE,
        label="tap",
    ),
    "macos-ios-xcuitest-ipad-landscape-v1": XCTestRecipe(
        recipe_id="macos-ios-xcuitest-ipad-landscape-v1",
        target=IOS_IPAD_TARGET,
        case=LANDSCAPE_CASE,
        label="landscape",
    ),
    "macos-ios-xcuitest-iphone-tap-v1": XCTestRecipe(
        recipe_id="macos-ios-xcuitest-iphone-tap-v1",
        target=IOS_IPHONE_TARGET,
        case=TAP_CASE,
        label="tap",
    ),
    "macos-ios-xcuitest-iphone-landscape-v1": XCTestRecipe(
        recipe_id="macos-ios-xcuitest-iphone-landscape-v1",
        target=IOS_IPHONE_TARGET,
        case=LANDSCAPE_CASE,
        label="landscape",
    ),
    "macos-ios-xcuitest-ipad-landscape-v2": XCTestRecipe(
        "macos-ios-xcuitest-ipad-landscape-v2",
        IOS_IPAD_TARGET,
        LANDSCAPE_CASE,
        "landscape",
        isolated_landscape=True,
    ),
    "macos-ios-xcuitest-iphone-landscape-v2": XCTestRecipe(
        "macos-ios-xcuitest-iphone-landscape-v2",
        IOS_IPHONE_TARGET,
        LANDSCAPE_CASE,
        "landscape",
        isolated_landscape=True,
    ),
}


@dataclass(frozen=True)
class ProductFile:
    path: str
    bytes: int
    sha256: str
    mode: int


@dataclass(frozen=True)
class ProductPin:
    root: Path
    fixture_bundle_id: str
    runner_bundle_id: str
    files: tuple[ProductFile, ...]
    tree_sha256: str
    manifest_sha256: str
    xctestrun_sha256: str

    @property
    def bundle_ids(self) -> tuple[str, str]:
        return self.fixture_bundle_id, self.runner_bundle_id

    @property
    def xctestrun_path(self) -> Path:
        return self.root / XCTESTRUN_NAME


def _require_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise MobileFixtureError(f"{label} must be a lowercase SHA-256")
    return value


def _tree_digest(files: tuple[ProductFile, ...]) -> str:
    payload = b"".join(
        (
            f"{item.path}\0{item.bytes}\0{item.sha256}\0"
            f"0o{item.mode:03o}\n"
        ).encode("utf-8")
        for item in files
    )
    return hashlib.sha256(payload).hexdigest()


def load_product_pin(
    path: Path | None = None, *, recipe: XCTestRecipe | None = None
) -> ProductPin:
    """Load the BOSS-provided manifest and verify its own immutable identity."""

    if recipe and recipe.isolated_landscape:
        name = "IOS_LANDSCAPE_PRODUCTS_PIN.json"
        manifest_bytes = 14710
        manifest_sha = "cd3cebf785695ec3a9c07c6e942b6d33c90dfc0f0007ad2580e9541d65f2dfb9"
        tree_sha = "a95880883817954aea8fd534407d1f279d7fe66fd7986a24e314030a6b32395c"
        plan_bytes = 7625
        plan_sha = "ec7d0a9dff13a50782938b66ed95d146f5033292c067d469d56497a021b6e30d"
        app_id = FIXTURE_BUNDLE_ID + ".landscape"
        runner_id = app_id + ".uitests.xctrunner"
    else:
        name = IOS_PRODUCTS_PIN_NAME
        manifest_bytes = IOS_PRODUCTS_PIN_BYTES
        manifest_sha = IOS_PRODUCTS_PIN_SHA256
        tree_sha = IOS_PRODUCTS_TREE_SHA256
        plan_bytes = XCTESTRUN_BYTES
        plan_sha = XCTESTRUN_SHA256
        app_id = FIXTURE_BUNDLE_ID
        runner_id = RUNNER_BUNDLE_ID
    pin_path = path or Path(__file__).with_name(name)
    try:
        info = pin_path.lstat()
        payload = pin_path.read_bytes()
    except OSError as error:
        raise MobileFixtureError("pinned iOS products manifest is unavailable") from error
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or len(payload) != manifest_bytes
        or hashlib.sha256(payload).hexdigest() != manifest_sha
    ):
        raise MobileFixtureError("pinned iOS products manifest changed")
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise MobileFixtureError("pinned iOS products manifest is invalid") from error
    if not isinstance(document, dict):
        raise MobileFixtureError("pinned iOS products manifest must be an object")
    root = document.get("fixture_root")
    fixture_bundle_id = document.get("fixture_bundle_id")
    runner_bundle_id = document.get("runner_bundle_id")
    raw_files = document.get("files")
    if (
        set(document) != {
            "fixture_root",
            "fixture_bundle_id",
            "runner_bundle_id",
            "files",
        }
        or not isinstance(root, str)
        or not Path(root).is_absolute()
        or fixture_bundle_id != app_id
        or runner_bundle_id != runner_id
        or not isinstance(raw_files, list)
        or len(raw_files) != 56
    ):
        raise MobileFixtureError("pinned iOS products identity changed")
    for value in (fixture_bundle_id, runner_bundle_id):
        if not isinstance(value, str) or BUNDLE_ID_RE.fullmatch(value) is None:
            raise MobileFixtureError("pinned iOS bundle identifier is invalid")

    files = []
    for raw in raw_files:
        if not isinstance(raw, dict) or set(raw) != {"path", "bytes", "sha256", "mode"}:
            raise MobileFixtureError("pinned iOS product entry is invalid")
        relative = Path(raw["path"])
        mode_text = raw.get("mode")
        if (
            not isinstance(raw["path"], str)
            or not raw["path"]
            or relative.is_absolute()
            or any(part in {"", ".", ".."} for part in relative.parts)
            or relative.as_posix() != raw["path"]
            or type(raw["bytes"]) is not int
            or raw["bytes"] < 0
            or not isinstance(mode_text, str)
            or re.fullmatch(r"0o[0-7]{3}", mode_text) is None
        ):
            raise MobileFixtureError("pinned iOS product entry is unsafe")
        files.append(
            ProductFile(
                path=raw["path"],
                bytes=raw["bytes"],
                sha256=_require_sha256(raw["sha256"], "product sha256"),
                mode=int(mode_text, 8),
            )
        )
    files.sort(key=lambda item: item.path)
    if len({item.path for item in files}) != len(files):
        raise MobileFixtureError("pinned iOS products contain duplicate paths")
    digest = _tree_digest(tuple(files))
    if digest != tree_sha:
        raise MobileFixtureError("pinned iOS products tree digest changed")
    xctestrun = next(
        (item for item in files if item.path == XCTESTRUN_NAME),
        None,
    )
    if (
        xctestrun is None
        or xctestrun.bytes != plan_bytes
        or xctestrun.sha256 != plan_sha
    ):
        raise MobileFixtureError("pinned xctestrun identity changed")
    return ProductPin(
        root=Path(root),
        fixture_bundle_id=fixture_bundle_id,
        runner_bundle_id=runner_bundle_id,
        files=tuple(files),
        tree_sha256=digest,
        manifest_sha256=manifest_sha,
        xctestrun_sha256=plan_sha,
    )


def verify_product_tree(pin: ProductPin) -> dict[str, Any]:
    """Verify all 56 files, modes, bytes, and absence of extra tree entries."""

    try:
        root_info = pin.root.lstat()
    except OSError as error:
        raise MobileFixtureError("pinned iOS products root is unavailable") from error
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise MobileFixtureError("pinned iOS products root is not a directory")

    expected = {item.path: item for item in pin.files}
    found: dict[str, ProductFile] = {}
    for current, directories, filenames in os.walk(pin.root, followlinks=False):
        current_path = Path(current)
        for name in tuple(directories):
            if (current_path / name).is_symlink():
                raise MobileFixtureError("pinned iOS products contain a symlink")
        for name in filenames:
            path = current_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise MobileFixtureError(
                    "pinned iOS products contain a non-regular file"
                )
            relative = path.relative_to(pin.root).as_posix()
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
            found[relative] = ProductFile(
                path=relative,
                bytes=info.st_size,
                sha256=digest.hexdigest(),
                mode=stat.S_IMODE(info.st_mode),
            )
    if found != expected:
        raise MobileFixtureError("pinned iOS products do not match the manifest")
    return {
        "fixture_root": str(pin.root),
        "tree_sha256": pin.tree_sha256,
        "file_manifest_sha256": pin.manifest_sha256,
        "file_count": len(found),
        "bytes": sum(item.bytes for item in found.values()),
        "fixture_bundle_id": pin.fixture_bundle_id,
        "runner_bundle_id": pin.runner_bundle_id,
        "xctestrun": XCTESTRUN_NAME,
        "xctestrun_sha256": pin.xctestrun_sha256,
    }


def xcodebuild_argv(
    recipe: XCTestRecipe,
    pin: ProductPin,
    result_bundle_path: Path,
    *,
    executable: str,
) -> tuple[str, ...]:
    if not result_bundle_path.is_absolute():
        raise MobileFixtureError("XCUITest result path must be absolute")
    return (
        executable,
        "test-without-building",
        "-xctestrun",
        str(pin.xctestrun_path),
        "-destination",
        f"platform=iOS Simulator,id={recipe.target.udid}",
        "-parallel-testing-enabled",
        "NO",
        "-maximum-concurrent-test-simulator-destinations",
        "1",
        f"-only-testing:{recipe.case_identifier}",
        "-resultBundlePath",
        str(result_bundle_path),
    )


def xcresult_tests_argv(result_bundle_path: Path, *, executable: str) -> tuple[str, ...]:
    return (
        executable,
        "get",
        "test-results",
        "tests",
        "--path",
        str(result_bundle_path),
        "--compact",
    )


def xcresult_attachments_argv(
    result_bundle_path: Path,
    output_path: Path,
    *,
    executable: str,
) -> tuple[str, ...]:
    return (
        executable,
        "export",
        "attachments",
        "--path",
        str(result_bundle_path),
        "--output-path",
        str(output_path),
    )

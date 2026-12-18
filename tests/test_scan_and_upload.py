"""Tests of scripts/scan_and_upload.py - no Docker, scanners or AWS needed."""

# Only for subprocess.CompletedProcess (fake command results)
import subprocess  # nosec B404
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError

import scan_and_upload as sau

TRIVY_REPORT = {
    "Results": [
        {
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2",
                    "PkgName": "zlib",
                    "InstalledVersion": "1.0",
                    "FixedVersion": "1.1",
                    "Severity": "HIGH",
                    "Title": "zlib: overflow",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2",
                },
                {
                    "VulnerabilityID": "CVE-1",
                    "PkgName": "tar",
                    "InstalledVersion": "2.0",
                    "Severity": "UNKNOWN",
                    "Description": "no title",
                },
            ]
        },
        # Same CVE + package again (e.g. found in another path)
        {
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2",
                    "PkgName": "zlib",
                    "InstalledVersion": "1.0",
                    "Severity": "HIGH",
                }
            ]
        },
        {"Target": "no vulnerabilities"},
    ]
}

GRYPE_REPORT = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-3",
                "severity": "Negligible",
                "dataSource": "https://security-tracker.debian.org/CVE-3",
                "fix": {"versions": ["1.2", "1.3"]},
            },
            "relatedVulnerabilities": [{"description": "from NVD"}],
            "artifact": {"name": "perl", "version": "5.40"},
        },
        {
            "vulnerability": {
                "id": "CVE-3",
                "severity": "Critical",
                "description": "own description",
                "fix": {"versions": []},
            },
            "artifact": {"name": "openssl", "version": "3.5"},
        },
    ]
}

WIZCLI_REPORT = {
    "status": {"state": "SUCCESS", "verdict": "FAILED_BY_POLICY"},
    "result": {
        "osPackages": [
            {
                "name": "zlib",
                "version": "1.0",
                "vulnerabilities": [
                    {
                        "name": "CVE-2",
                        "severity": "HIGH",
                        "fixedVersion": "1.1",
                        "source": "https://security-tracker.debian.org/CVE-2",
                        "description": "zlib: overflow",
                    }
                ],
            },
            {"name": "tar", "version": "2.0", "vulnerabilities": None},
        ],
        "libraries": [
            {
                "name": "wheel",
                "version": "0.45",
                "vulnerabilities": [
                    {"name": "CVE-4", "severity": "INFORMATIONAL"}
                ],
            }
        ],
        "cpes": [
            {
                "name": "cpe:2.3:a:python:python",
                "version": "3.11",
                "vulnerabilities": [
                    {"name": "CVE-5", "severity": "MEDIUM", "fixedVersion": ""}
                ],
            }
        ],
        "secrets": None,
    },
}

AIKIDO_REPORT = {
    "image_name": "alpine",
    "findings": [
        {
            "type": "open_source",
            "severity": "High",
            "package_name": "openssl",
            "installed_version": "1.1",
            "fix_versions": ["1.2", "3.0"],
            "cve_id": "CVE-6",
            "file": "/var/lib/dpkg/status.d/libssl1.1",
            "description": "CVE-6 in openssl",
        },
        # Same CVE + package in another file
        {
            "severity": "High",
            "package_name": "openssl",
            "cve_id": "CVE-6",
            "file": "/var/lib/dpkg/status.d/openssl",
        },
        {
            "severity": "Low",
            "package_name": "nodejs",
            "installed_version": "18",
            "fix_versions": [],
            "cve_id": "AIKIDO-2026-1",
        },
        {"type": "no_cve", "severity": "High"},
    ],
}


def test_load_images(tmp_path: Path) -> None:
    """Groups, vendors and descriptions are read in file order."""
    images_file = tmp_path / "images.yml"
    images_file.write_text(
        "python:\n"
        "  description: Python interpreter\n"
        "  images:\n"
        "    docker:\n"
        "      image: docker.io/python:alpine\n"
        "      description: Docker Official Image\n"
        "base:\n"
        "  images:\n"
        "    alpine:\n"
        "      image: docker.io/alpine:latest\n",
        encoding="utf-8",
    )

    assert sau.load_images(images_file) == [
        sau.Image(
            "python",
            "Python interpreter",
            "docker",
            "docker.io/python:alpine",
            "Docker Official Image",
        ),
        sau.Image("base", "", "alpine", "docker.io/alpine:latest", ""),
    ]


def test_real_images_file() -> None:
    """The repository images.yml is valid and every image is unique."""
    images = sau.load_images(sau.REPO_ROOT / "images.yml")
    assert images
    assert all(image.image and image.description for image in images)
    assert len({image.image for image in images}) == len(images)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("CRITICAL", "CRITICAL"),
        ("High", "HIGH"),
        ("medium", "MEDIUM"),
        ("Negligible", "LOW"),
        ("INFORMATIONAL", "LOW"),
        ("Unknown", "UNKNOWN"),
        ("whatever", "UNKNOWN"),
        (None, "UNKNOWN"),
    ],
)
def test_normalize_severity(value: str | None, expected: str) -> None:
    """Scanner severities map to the dashboard severities."""
    assert sau.normalize_severity(value) == expected


def test_trivy_cves() -> None:
    """One entry per CVE + package, sorted, missing fields are empty."""
    assert sau.trivy_cves(TRIVY_REPORT) == [
        {
            "cve_id": "CVE-1",
            "severity": "UNKNOWN",
            "description": "no title",
            "url": "",
            "package_name": "tar",
            "installed_version": "2.0",
            "fixed_version": "",
        },
        {
            "cve_id": "CVE-2",
            "severity": "HIGH",
            "description": "zlib: overflow",
            "url": "https://avd.aquasec.com/nvd/cve-2",
            "package_name": "zlib",
            "installed_version": "1.0",
            "fixed_version": "1.1",
        },
    ]


def test_grype_cves() -> None:
    """Negligible is LOW, fix versions are joined, NVD text is a fallback."""
    assert sau.grype_cves(GRYPE_REPORT) == [
        {
            "cve_id": "CVE-3",
            "severity": "CRITICAL",
            "description": "own description",
            "url": "",
            "package_name": "openssl",
            "installed_version": "3.5",
            "fixed_version": "",
        },
        {
            "cve_id": "CVE-3",
            "severity": "LOW",
            "description": "from NVD",
            "url": "https://security-tracker.debian.org/CVE-3",
            "package_name": "perl",
            "installed_version": "5.40",
            "fixed_version": "1.2, 1.3",
        },
    ]


def test_wizcli_cves() -> None:
    """OS packages, libraries and CPEs, INFORMATIONAL is LOW."""
    assert sau.wizcli_cves(WIZCLI_REPORT) == [
        {
            "cve_id": "CVE-2",
            "severity": "HIGH",
            "description": "zlib: overflow",
            "url": "https://security-tracker.debian.org/CVE-2",
            "package_name": "zlib",
            "installed_version": "1.0",
            "fixed_version": "1.1",
        },
        {
            "cve_id": "CVE-4",
            "severity": "LOW",
            "description": "",
            "url": "",
            "package_name": "wheel",
            "installed_version": "0.45",
            "fixed_version": "",
        },
        {
            "cve_id": "CVE-5",
            "severity": "MEDIUM",
            "description": "",
            "url": "",
            "package_name": "python",
            "installed_version": "3.11",
            "fixed_version": "",
        },
    ]
    assert not sau.wizcli_cves({"result": None})


def test_aikido_cves() -> None:
    """One entry per CVE + package, no description, findings need an ID."""
    assert sau.aikido_cves(AIKIDO_REPORT) == [
        {
            "cve_id": "AIKIDO-2026-1",
            "severity": "LOW",
            "description": "",
            "url": "https://intel.aikido.dev/cve/AIKIDO-2026-1",
            "package_name": "nodejs",
            "installed_version": "18",
            "fixed_version": "",
        },
        {
            "cve_id": "CVE-6",
            "severity": "HIGH",
            "description": "",
            "url": "https://intel.aikido.dev/cve/CVE-6",
            "package_name": "openssl",
            "installed_version": "1.1",
            "fixed_version": "1.2, 3.0",
        },
    ]
    assert not sau.aikido_cves({"findings": None})


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("cpe:2.3:a:python:python", "python"),
        ("cpe:2.3:a", "cpe:2.3:a"),
        ("zlib", "zlib"),
    ],
)
def test_wizcli_package(name: str, expected: str) -> None:
    """CPEs become their product name, other names stay."""
    assert sau.wizcli_package(name) == expected


@pytest.mark.parametrize("content", ["", "not json", "[1, 2]"])
def test_read_report_invalid(tmp_path: Path, content: str) -> None:
    """Empty, invalid or unexpected reports give no CVEs."""
    report = tmp_path / "report.json"
    report.write_text(content, encoding="utf-8")
    assert not sau.read_report(report)
    assert not sau.read_report(tmp_path / "missing.json")
    assert not sau.trivy_cves(sau.read_report(report))


INFO = {
    "version": "0.76.2",
    "db": "2026-11-20",
    "digest": "sha256:0",
    "size": 1234,
    "created": "2026-11-19T10:00:00Z",
}


def test_scan_items() -> None:
    """CVEs go to their own partition, HISTORY and LATEST come last."""
    image = sau.Image("python", "Python", "docker", "python:alpine", "Doc")
    cves = sau.trivy_cves(TRIVY_REPORT)
    info = INFO

    items = sau.scan_items(image, "trivy", info, cves, "2026-11-20T00:00:00Z")

    expires_at = (
        int(datetime.fromisoformat("2026-11-20T00:00:00Z").timestamp())
        + 2 * 365 * 24 * 60 * 60
    )
    cves_pk = "CVES#python#docker#trivy#2026-11-20T00:00:00Z"
    assert [(item["pk"], item["sk"]) for item in items] == [
        (cves_pk, "CVE-1#tar"),
        (cves_pk, "CVE-2#zlib"),
        ("HISTORY#python", "2026-11-20T00:00:00Z#docker#trivy"),
        ("LATEST", "python#docker#trivy"),
    ]
    assert all(item["expires_at"] == expires_at for item in items)
    summary = {
        "group": "python",
        "vendor": "docker",
        "image": "python:alpine",
        "scanner": "trivy",
        "scanner_version": "0.76.2",
        "scanner_db": "2026-11-20",
        "image_digest": "sha256:0",
        "image_size": 1234,
        "image_created": "2026-11-19T10:00:00Z",
        "image_platform": "",
        "image_platform_digest": "",
        "scanned_at": "2026-11-20T00:00:00Z",
        "cves_pk": cves_pk,
        "cve_total": 2,
        "cve_critical": 0,
        "cve_high": 1,
        "cve_medium": 0,
        "cve_low": 0,
        "cve_fixable": 1,
        "expires_at": expires_at,
    }
    assert items[-2] == {
        "pk": "HISTORY#python",
        "sk": "2026-11-20T00:00:00Z#docker#trivy",
        **summary,
    }
    assert items[-1] == {
        "pk": "LATEST",
        "sk": "python#docker#trivy",
        **summary,
        "group_description": "Python",
        "image_description": "Doc",
        "top_fixable": [
            {
                "cve_id": "CVE-2",
                "severity": "HIGH",
                "package_name": "zlib",
                "installed_version": "1.0",
                "fixed_version": "1.1",
            }
        ],
    }


def test_scan_items_definition() -> None:
    """The DHI definition is stored only when the image has one."""
    image = sau.Image("python", "Python", "dhi", "dhi.io/python:3", "Doc")
    info = INFO | {"definition": "image/python/debian-13/3.15"}
    items = sau.scan_items(image, "trivy", info, [], "2026-11-20T00:00:00Z")
    assert [item["image_definition"] for item in items] == [
        "image/python/debian-13/3.15"
    ] * 2


def cve(cve_id: str, fixed_version: str = "") -> sau.CVE:
    """A CVE entry of package "pkg"."""
    return {
        "cve_id": cve_id,
        "severity": "HIGH",
        "description": "",
        "url": "",
        "package_name": "pkg",
        "installed_version": "1.0",
        "fixed_version": fixed_version,
    }


def test_top_fixable() -> None:
    """Only CVEs with a fix, worst first, limited."""
    cves = [
        {**cve("CVE-LOW", "1"), "severity": "LOW"},
        cve("CVE-NOFIX"),
        {**cve("CVE-CRIT", "2"), "severity": "CRITICAL"},
        {**cve("CVE-UNK", "3"), "severity": "UNKNOWN"},
        cve("CVE-HIGH", "4"),
    ]

    assert [c["cve_id"] for c in sau.top_fixable(cves, limit=3)] == [
        "CVE-CRIT",
        "CVE-HIGH",
        "CVE-LOW",
    ]
    assert sorted(sau.top_fixable(cves)[0]) == [
        "cve_id",
        "fixed_version",
        "installed_version",
        "package_name",
        "severity",
    ]


def test_lifecycle_items() -> None:
    """New, newly fixable and removed CVEs change, the others not."""
    latest = {"sk": "g#v#trivy", "scanned_at": "D2", "expires_at": 9}
    old = {"pk": "LIFECYCLE#g#v#trivy", "expires_at": 1}
    previous = [
        {**old, "sk": "CVE-SAME#pkg", "first_seen": "D0"},
        {**old, "sk": "CVE-FIX#pkg", "first_seen": "D0"},
        {**old, "sk": "CVE-GONE#pkg", "first_seen": "D1"},
        {**old, "sk": "CVE-BACK#pkg", "first_seen": "D0", "removed_at": "D1"},
        {**old, "sk": "CVE-OLD#pkg", "first_seen": "D0", "removed_at": "D1"},
    ]
    cves = [
        cve("CVE-SAME"),
        cve("CVE-FIX", "1.1"),
        cve("CVE-BACK"),
        cve("CVE-NEW", "2.0"),
    ]

    changed = {
        item["sk"]: item
        for item in sau.lifecycle_items(latest, previous, cves)
    }

    assert set(changed) == {
        "CVE-FIX#pkg",
        "CVE-BACK#pkg",
        "CVE-BACK#pkg#D1",
        "CVE-NEW#pkg",
        "CVE-GONE#pkg",
    }
    assert all(item["expires_at"] == 9 for item in changed.values())
    assert changed["CVE-FIX#pkg"]["first_seen"] == "D0"
    assert changed["CVE-FIX#pkg"]["fix_seen"] == "D2"
    assert changed["CVE-FIX#pkg"]["fixed_version"] == "1.1"
    assert changed["CVE-BACK#pkg"]["first_seen"] == "D2"
    assert "removed_at" not in changed["CVE-BACK#pkg"]
    # The finished lifecycle is kept under its own key
    assert changed["CVE-BACK#pkg#D1"]["first_seen"] == "D0"
    assert changed["CVE-BACK#pkg#D1"]["removed_at"] == "D1"
    assert changed["CVE-NEW#pkg"] == {
        "pk": "LIFECYCLE#g#v#trivy",
        "sk": "CVE-NEW#pkg",
        "cve_id": "CVE-NEW",
        "package_name": "pkg",
        "severity": "HIGH",
        "installed_version": "1.0",
        "fixed_version": "2.0",
        "first_seen": "D2",
        "fix_seen": "D2",
        "expires_at": 9,
    }
    assert changed["CVE-GONE#pkg"]["removed_at"] == "D2"
    assert changed["CVE-GONE#pkg"]["first_seen"] == "D1"


@pytest.mark.parametrize(
    ("returncode", "stdout", "expected"),
    [
        (
            0,
            (
                '{"RepoDigests": ["a/b@sha256:1"], "Size": 42,'
                ' "Created": "2026-11-19T10:00:00Z"}'
            ),
            {
                "digest": "sha256:1",
                "size": 42,
                "created": "2026-11-19T10:00:00Z",
            },
        ),
        (
            0,
            (
                '{"Created": "1970-01-01T00:00:00Z", "Config": {"Labels":'
                ' {"org.opencontainers.image.created": "2026-11-23"}}}'
            ),
            {"digest": "unknown", "size": 0, "created": "2026-11-23"},
        ),
        (
            0,
            '{"Created": "1970-01-01T00:00:00Z", "Config": {"Labels": null}}',
            {
                "digest": "unknown",
                "size": 0,
                "created": "1970-01-01T00:00:00Z",
            },
        ),
        (0, '{"RepoDigests": []}', {"digest": "unknown", "size": 0}),
        # The fake run() answers docker manifest inspect with the same JSON:
        # an image index, then a single-platform image (= its own build)
        (
            0,
            (
                '{"RepoDigests": ["a/b@sha256:i"], "Os": "linux",'
                ' "Architecture": "arm64", "manifests": [{"digest":'
                ' "sha256:arm", "platform": {"os": "linux",'
                ' "architecture": "arm64", "variant": "v8"}}]}'
            ),
            {"digest": "sha256:i", "size": 0, "platform": "linux/arm64"}
            | {"platform_digest": "sha256:arm"},
        ),
        (
            0,
            (
                '{"RepoDigests": ["a/b@sha256:i"], "Os": "linux",'
                ' "Architecture": "arm64", "Variant": null, "Config":'
                ' {"Labels": {"com.docker.dhi.definition": "image/x/3"}}}'
            ),
            {"digest": "sha256:i", "size": 0, "platform": "linux/arm64"}
            | {"platform_digest": "sha256:i", "definition": "image/x/3"},
        ),
        (0, "not json", {"digest": "unknown", "size": 0}),
        (0, "[]", {"digest": "unknown", "size": 0}),
        (1, "", {"digest": "unknown", "size": 0}),
    ],
)
def test_image_metadata(
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    stdout: str,
    expected: dict[str, Any],
) -> None:
    """Digest, size and creation date - "unknown" / 0 / "" when missing."""
    monkeypatch.setattr(
        sau,
        "run",
        lambda command: subprocess.CompletedProcess(
            command, returncode, stdout, ""
        ),
    )

    assert sau.image_metadata("alpine") == {
        "created": "",
        "definition": "",
        "platform": "",
        "platform_digest": "",
        **expected,
    }


def test_build_digest() -> None:
    """The build of the platform, the variant only when known and unique."""
    builds = (("amd64", ""), ("arm64", "v8"), ("arm", "v7"), ("arm", "v6"))
    index = {
        "manifests": [
            {
                "digest": f"sha256:{arch}{variant}",
                "platform": {"os": "linux", "architecture": arch}
                | ({"variant": variant} if variant else {}),
            }
            for arch, variant in builds
        ]
    }
    assert sau.build_digest(index, "i", "linux/arm64") == "sha256:arm64v8"
    assert sau.build_digest(index, "i", "linux/arm/v7") == "sha256:armv7"
    assert not sau.build_digest(index, "i", "linux/arm")  # v7 or v6
    assert not sau.build_digest(index, "i", "linux/s390x")


class FakeTable:
    """DynamoDB table stand-in: records how and in which order items land.

    events: ("batch", sk) for batch writer items, ("flushed", "") when the
    batch writer finished, ("put", sk) for a single PutItem.
    """

    def __init__(self, fail_sk: str = "") -> None:
        self.items: list[dict[str, Any]] = []
        self.events: list[tuple[str, str]] = []
        self.loaded = False
        self.fail_sk = fail_sk

    def load(self) -> None:
        """Like Table.load() (DescribeTable)."""
        self.loaded = True

    @contextmanager
    def batch_writer(self):  # type: ignore[no-untyped-def]
        """Like Table.batch_writer(): items are stored when it finishes."""
        batch = FakeBatch()
        yield batch
        for item in batch.items:
            self.items.append(item)
            self.events.append(("batch", item["sk"]))
        self.events.append(("flushed", ""))

    # "Item" like the boto3 keyword argument
    # pylint: disable-next=invalid-name
    def put_item(self, Item: dict[str, Any]) -> None:
        """Like Table.put_item(), fails for the fail_sk item."""
        if Item["sk"] == self.fail_sk:
            raise ClientError(
                {"Error": {"Code": "ProvisionedThroughputExceededException"}},
                "PutItem",
            )
        self.items.append(Item)
        self.events.append(("put", Item["sk"]))

    # pylint: disable-next=invalid-name
    def query(self, **kwargs: Any) -> dict[str, Any]:
        """Like Table.query(): two pages (one item each) of the partition."""
        pk = kwargs["KeyConditionExpression"].get_expression()["values"][1]
        found = [item for item in self.items if item["pk"] == pk]
        start = kwargs.get("ExclusiveStartKey", 0)
        page: dict[str, Any] = {"Items": found[start:][:1]}
        if start + 1 < len(found):
            page["LastEvaluatedKey"] = start + 1
        return page


class FakeBatch:  # pylint: disable=too-few-public-methods
    """Batch writer stand-in collecting the items."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    # pylint: disable-next=invalid-name
    def put_item(self, Item: dict[str, Any]) -> None:
        """Like the batch writer put_item()."""
        self.items.append(Item)


def test_upload_writes_latest_after_all_cves_then_lifecycle() -> None:
    """HISTORY, LATEST are PutItems after the CVEs, lifecycle comes last."""
    image = sau.Image("python", "Python", "docker", "python:alpine", "Doc")
    cves = sau.trivy_cves(TRIVY_REPORT)
    table = FakeTable()
    # CVE-1 and CVE-3 known from earlier scans
    table.items = [
        {"pk": "LIFECYCLE#python#docker#trivy", "sk": sk, "first_seen": "D0"}
        for sk in ("CVE-1#tar", "CVE-3#perl")
    ]

    sau.upload(
        table, sau.scan_items(image, "trivy", INFO, cves, "2026-11-20"), cves
    )

    assert table.events == [
        ("batch", "CVE-1#tar"),
        ("batch", "CVE-2#zlib"),
        ("flushed", ""),
        ("put", "2026-11-20#docker#trivy"),
        ("put", "python#docker#trivy"),
        # New CVE-2, removed CVE-3 - known CVE-1 unchanged
        ("batch", "CVE-2#zlib"),
        ("batch", "CVE-3#perl"),
        ("flushed", ""),
    ]


def test_scan_skips_secret_scanning_and_db_updates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Scans only look for vulnerabilities with the databases of the run."""
    commands: list[list[str]] = []

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sau, "run", fake_run)

    sau.scan("alpine:latest", "trivy", tmp_path)
    sau.scan("alpine:latest", "grype", tmp_path)
    assert {"--scanners", "vuln", "--skip-db-update"} <= set(commands[0])
    assert commands[1][:3] == ["grype", "alpine:latest", "--by-cve"]


@pytest.mark.parametrize(
    ("returncode", "ok"), [(0, True), (4, True), (1, False)]
)
def test_scan_wizcli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int, ok: bool
) -> None:
    """wizcli: all CVEs, built-in policy, no publishing, exit 0 or 4."""
    commands: list[list[str]] = []

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        (tmp_path / "wizcli.json").write_text(
            '{"status": {"state": "SUCCESS"}, "result": {}}', encoding="utf-8"
        )
        return subprocess.CompletedProcess(command, returncode, "", "")

    monkeypatch.setattr(sau, "run", fake_run)

    assert (sau.scan("alpine:latest", "wizcli", tmp_path) == []) is ok
    assert {"--by-policy-hits", "DISABLED", "--no-publish", "--timeout"} <= (
        set(commands[0])
    )
    assert "Default vulnerabilities policy" in commands[0]


def test_scan_aikido(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """aikido: Docker image, all CVEs, API key not on the command line."""
    commands: list[list[str]] = []

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        (tmp_path / "aikido.json").write_text(
            '{"findings": []}', encoding="utf-8"
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sau, "run", fake_run)

    assert sau.scan("alpine:latest", "aikido", tmp_path) == []
    command = commands[0]
    assert command[:3] == ["docker", "run", "--rm"]
    assert command[command.index("--env") + 1] == "AIKIDO_API_KEY"
    assert f"{tmp_path}:/out" in command
    start = command.index(sau.AIKIDO_IMAGE) + 1
    assert command[start:][:3] == [
        "ephemeral-image-scan",
        "alpine:latest",
        "--include-unfixed",
    ]
    assert "/out/aikido.json" in command


@pytest.mark.parametrize(
    ("credentials", "scanners"),
    [
        (True, ["trivy", "grype", "wizcli", "aikido"]),
        (False, ["trivy", "grype"]),
    ],
)
def test_scanner_info_only_with_credentials(
    monkeypatch: pytest.MonkeyPatch, credentials: bool, scanners: list[str]
) -> None:
    """wizcli / aikido scan only with credentials (wizcli version: stderr)."""
    outputs = {
        "trivy": '{"Version": "0.77.0"}',
        "grype": '{"version": "0.122.1", "built": "2026-12-05"}',
        "docker": "1.0.166\n",
    }

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        stdout = outputs.get(command[0], "")
        stderr = "Wiz CLI v1.87.0-31b5fd6, built 2026-11-28T17:51:08Z"
        return subprocess.CompletedProcess(command, 0, stdout, stderr)

    monkeypatch.setattr(sau, "run", fake_run)
    monkeypatch.delenv("WIZ_CLIENT_ID", raising=False)
    monkeypatch.delenv("WIZ_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("AIKIDO_API_KEY", raising=False)
    if credentials:
        monkeypatch.setenv("WIZ_CLIENT_ID", "id")
        monkeypatch.setenv("WIZ_CLIENT_SECRET", "secret")
        monkeypatch.setenv("AIKIDO_API_KEY", "key")

    info = sau.scanner_info()
    assert list(info) == scanners
    if credentials:
        assert info["wizcli"] == {"version": "1.87.0-31b5fd6", "db": ""}
        assert info["aikido"] == {"version": "1.0.166", "db": ""}


@pytest.mark.parametrize(
    ("scanner", "report", "expected"),
    [
        # Valid reports without vulnerabilities: 0 CVEs
        ("trivy", '{"SchemaVersion": 2, "Results": []}', []),
        ("grype", '{"matches": []}', []),
        # Missing, invalid or foreign reports: a failed scan, not 0 CVEs
        ("trivy", None, None),
        ("trivy", "not json", None),
        ("trivy", '{"matches": []}', None),
        ("grype", '{"SchemaVersion": 2}', None),
        ("wizcli", '{"status": {"state": "SUCCESS"}, "result": {}}', []),
        ("wizcli", '{"status": {"state": "FAILED"}, "result": null}', None),
        ("wizcli", '{"matches": []}', None),
        ("aikido", '{"findings": []}', []),
        ("aikido", '{"matches": []}', None),
        ("aikido", None, None),
    ],
)
def test_scan_rejects_invalid_reports(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    scanner: str,
    report: str | None,
    expected: list[sau.CVE] | None,
) -> None:
    """A scan that exits 0 without a valid report is a failed scan."""

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        if report is not None:
            (tmp_path / f"{scanner}.json").write_text(report, encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sau, "run", fake_run)

    assert sau.scan("alpine:latest", scanner, tmp_path) == expected


def fake_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    table: FakeTable,
    failing: tuple[str, ...] = (),
) -> None:
    """Prepare main(): images good / broken / half, fake commands + table.

    failing: commands (joined by spaces) that exit with 1.
    """
    images_file = tmp_path / "images.yml"
    images_file.write_text(
        "base:\n"
        "  images:\n"
        "    good: {image: good:latest, description: Good}\n"
        "    broken: {image: broken:latest, description: Not pullable}\n"
        "    half: {image: half:latest, description: grype fails}\n",
        encoding="utf-8",
    )

    def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
        failed = " ".join(command) in failing
        return subprocess.CompletedProcess(command, 1 if failed else 0, "", "")

    def fake_scan(image: str, scanner: str, _: Path) -> list[sau.CVE] | None:
        if image == "half:latest" and scanner == "grype":
            return None
        return sau.trivy_cves(TRIVY_REPORT)

    monkeypatch.setenv("IMAGES_FILE", str(images_file))
    monkeypatch.delenv("CI", raising=False)
    # Never the job summary of the CI run of these tests
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    monkeypatch.setattr("sys.argv", ["scan_and_upload.py", "upload"])
    monkeypatch.setattr(sau, "run", fake_run)
    monkeypatch.setattr(sau, "scan", fake_scan)
    monkeypatch.setattr(
        sau,
        "image_metadata",
        lambda _: {
            "digest": "sha256:0",
            "size": 1,
            "created": "",
            "platform": "linux/arm64",
            "platform_digest": "sha256:1",
        },
    )
    monkeypatch.setattr(
        sau,
        "scanner_info",
        lambda: {s: {"version": "1", "db": "2"} for s in ("trivy", "grype")},
    )
    monkeypatch.setattr(
        sau.boto3,
        "resource",
        lambda *_, **__: type("R", (), {"Table": lambda _, __: table})(),
    )


def test_main_uploads_good_scans_and_reports_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: Any
) -> None:
    """Failed pulls, scans and uploads are skipped and reported, exit 1."""
    table = FakeTable(fail_sk="base#good#grype")
    fake_main(
        monkeypatch, tmp_path, table, failing=("docker pull broken:latest",)
    )

    assert sau.main() == 1

    assert table.loaded
    latest = [item["sk"] for item in table.items if item["pk"] == "LATEST"]
    assert latest == ["base#good#trivy", "base#half#trivy"]
    days = [item for item in table.items if item["pk"] == "DAYS"]
    # Written at the start, again with finished_at after all uploads
    assert [day["sk"] for day in days] == [days[0]["sk"]] * 2
    assert len(days[0]["sk"]) == len("2026-11-20")
    assert "finished_at" not in days[0]
    assert days[1]["finished_at"] >= days[1]["sk"]
    assert table.events[-1] == ("put", days[1]["sk"])
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert summary in capsys.readouterr().out
    assert "| `good:latest` | trivy | " in summary
    assert "| `half:latest` | trivy | " in summary
    assert "- ❌ broken:latest (pull)" in summary
    assert "- ❌ good:latest (grype upload)" in summary
    assert "- ❌ half:latest (grype)" in summary


def test_main_fails_in_ci_without_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """In CI, missing Wiz / Aikido credentials fail the run, scans run."""
    table = FakeTable()
    fake_main(monkeypatch, tmp_path, table)
    monkeypatch.setenv("CI", "true")
    # Every scan works - the missing credentials are the only failure
    monkeypatch.setattr(sau, "scan", lambda *_: sau.trivy_cves(TRIVY_REPORT))

    assert sau.main() == 1

    assert len([i for i in table.items if i["pk"] == "LATEST"]) == 6
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "- ❌ wizcli (no Wiz credentials)" in summary
    assert "- ❌ aikido (no AIKIDO_API_KEY)" in summary


def test_main_keeps_the_order_with_parallel_scanners(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SCAN_WORKERS runs the scanners in parallel, results keep the order."""
    table = FakeTable()
    fake_main(monkeypatch, tmp_path, table)
    monkeypatch.setenv("SCAN_WORKERS", "4")
    # Both scanners must run at the same time, else the barrier times out
    barrier = threading.Barrier(2, timeout=5)

    def fake_scan(_: str, scanner: str, __: Path) -> list[sau.CVE]:
        barrier.wait()
        return sau.trivy_cves(TRIVY_REPORT) if scanner == "trivy" else []

    monkeypatch.setattr(sau, "scan", fake_scan)

    assert sau.main() == 0

    latest = [item for item in table.items if item["pk"] == "LATEST"]
    assert [item["sk"] for item in latest] == [
        f"base#{vendor}#{scanner}"
        for vendor in ("good", "broken", "half")
        for scanner in ("trivy", "grype")
    ]
    # Every result is stored under its own scanner
    assert all(
        (item["cve_total"] > 0) == (item["scanner"] == "trivy")
        for item in latest
    )


def test_main_stops_when_a_database_update_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without a fresh vulnerability database nothing is scanned."""
    table = FakeTable()
    fake_main(monkeypatch, tmp_path, table, failing=("grype db update",))

    with pytest.raises(SystemExit, match="grype db update failed"):
        sau.main()

    assert not table.items

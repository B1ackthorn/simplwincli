from __future__ import annotations


import pytest

from simplwin_assets import (
    CrestronMasterManifestSource,
    EnvironmentDevSecretResolver,
    HttpPolicy,
    NuGetV3Source,
    SourceError,
)


MANIFEST = b"""<?xml version="1.0"?>
<UpdateInformation>
  <MinMasterInstallerVer>3.00.06</MinMasterInstallerVer>
  <Product Id="9" Version="228.55.001.00">
    <Name>Crestron Database</Name><Date>6/22/2026</Date>
    <Download>/software/crestron_database/crestron_database_228.55.001.00.exe</Download>
    <Size Units="MB">436.59</Size><Dependency />
  </Product>
  <Product Id="10" Version="200.459.001.00">
    <Name>Device Database</Name><Date>6/30/2026</Date>
    <Download>/software/device_database/device_database_200.459.001.00.exe</Download>
    <Size Units="MB">492.9</Size>
    <Dependency><Product Id="9" Version="228.55.001.00" MinRequiredVersion="209.00.002.00" OptionalDependency="0" /></Dependency>
  </Product>
</UpdateInformation>
"""


def test_crestron_manifest_discovers_database_products(monkeypatch) -> None:
    source = CrestronMasterManifestSource()
    monkeypatch.setattr(source.http, "read_bounded", lambda _url: MANIFEST)
    products = source.discover()
    selected = source.select(products)
    assert [(item.product_id, item.version) for item in selected] == [
        ("9", "228.55.001.00"),
        ("10", "200.459.001.00"),
    ]
    assert selected[1].dependencies[0].minimum_version == "209.00.002.00"
    assert source.download_url(selected[0]) == (
        "https://www.crestron.com/software/crestron_database/"
        "crestron_database_228.55.001.00.exe"
    )


def test_crestron_manifest_rejects_dtd_and_unsafe_download(monkeypatch) -> None:
    source = CrestronMasterManifestSource()
    monkeypatch.setattr(
        source.http,
        "read_bounded",
        lambda _url: b'<!DOCTYPE x [<!ENTITY y SYSTEM "file:///etc/passwd">]><UpdateInformation/>',
    )
    with pytest.raises(SourceError, match="DTD"):
        source.discover()

    unsafe = MANIFEST.replace(
        b"/software/crestron_database/crestron_database_228.55.001.00.exe",
        b"/../../secret",
    )
    monkeypatch.setattr(source.http, "read_bounded", lambda _url: unsafe)
    with pytest.raises(SourceError, match="unsafe"):
        source.discover()


def test_nuget_adapter_uses_flat_container_and_validates_versions(monkeypatch) -> None:
    source = NuGetV3Source()
    monkeypatch.setattr(
        source.http,
        "read_bounded",
        lambda _url: b'{"versions":["2.21.257","2.21.274"]}',
    )
    assert source.versions("Crestron.SimplSharp.SDK.Library")[-1] == "2.21.274"
    package = source.package("Crestron.SimplSharp.SDK.Library", "2.21.274")
    assert package.package_url.endswith(
        "/crestron.simplsharp.sdk.library/2.21.274/"
        "crestron.simplsharp.sdk.library.2.21.274.nupkg"
    )


def test_http_policy_and_secret_refs_fail_closed(monkeypatch) -> None:
    with pytest.raises(SourceError, match="allowed hosts"):
        HttpPolicy(())
    resolver = EnvironmentDevSecretResolver()
    monkeypatch.setenv("TEST_ONLY_SECRET", "sensitive")
    assert resolver.resolve("env-dev:TEST_ONLY_SECRET") == "sensitive"
    with pytest.raises(SourceError, match="only env-dev"):
        resolver.resolve("vault:crestron/account")

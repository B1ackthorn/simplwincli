from __future__ import annotations

from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from simplwin_home.layout import HomeNames
from simplwin_home.project_build import LockedHomeBuildError, _check_msbuild_xml

EXAMPLE = Path(__file__).resolve().parents[3] / "examples/home-driver/ExampleHome/ExampleHome.csproj"
NAMES = HomeNames.extension("ExampleHome")


def _project(body: str, attributes: str = 'Sdk="Microsoft.NET.Sdk"') -> ET.Element:
    return ET.fromstring(f"<Project {attributes}>{body}</Project>")


def test_the_shipped_example_is_admitted() -> None:
    _check_msbuild_xml(ET.fromstring(EXAMPLE.read_bytes()), NAMES)


@pytest.mark.parametrize("body", [
    "<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildProjectDirectory)/src/Hook.cs"
    "</CustomAfterMicrosoftCommonTargets></PropertyGroup>",
    "<PropertyGroup><CustomBeforeMicrosoftCommonProps>/tmp/x</CustomBeforeMicrosoftCommonProps></PropertyGroup>",
    "<PropertyGroup><LanguageTargets>src/Hook.cs</LanguageTargets></PropertyGroup>",
    "<PropertyGroup><CscToolPath>/tmp</CscToolPath></PropertyGroup>",
    "<PropertyGroup><MSBuildProjectExtensionsPath>src/</MSBuildProjectExtensionsPath></PropertyGroup>",
    "<PropertyGroup><DefaultItemExcludes>src/Hook.cs</DefaultItemExcludes></PropertyGroup>",
    "<PropertyGroup><Description>$([System.IO.File]::ReadAllText('/etc/hostname'))</Description></PropertyGroup>",
    "<PropertyGroup><AssemblyName>../../escape</AssemblyName></PropertyGroup>",
    "<PropertyGroup><TargetFramework>net472/../..</TargetFramework></PropertyGroup>",
    "<PropertyGroup Condition=\"$([System.IO.File]::Exists('/etc/passwd'))\"><Version>1</Version></PropertyGroup>",
    "<PropertyGroup><Version Label=\"x\">1</Version></PropertyGroup>",
    '<Sdk Name="Planted.Sdk" Version="1.0.0" />',
    '<Import Project="Sdk.props" Sdk="Planted.Sdk" />',
    '<UsingTask TaskName="T" TaskFactory="RoslynCodeTaskFactory" AssemblyFile="x.dll" />',
    '<Target Name="T"><Copy SourceFiles="a" DestinationFolder="/tmp" /></Target>',
    "<ItemDefinitionGroup />",
    '<ItemGroup><Analyzer Include="planted.dll" /></ItemGroup>',
    '<ItemGroup><Reference Include="Planted"><HintPath>../planted.dll</HintPath></Reference></ItemGroup>',
    '<ItemGroup><Reference Include="../planted.dll" /></ItemGroup>',
    '<ItemGroup><PackageReference Include="A" Version="1" GeneratePathProperty="true" /></ItemGroup>',
    '<ItemGroup><PackageReference Include="$(Name)" Version="1" /></ItemGroup>',
    '<ItemGroup><PackageReference Update="A" Version="1" /></ItemGroup>',
])
def test_content_that_msbuild_would_act_on_is_refused(body: str) -> None:
    with pytest.raises(LockedHomeBuildError):
        _check_msbuild_xml(_project(body), NAMES)


@pytest.mark.parametrize("attributes", [
    'Sdk="Microsoft.NET.Sdk" InitialTargets="T"',
    'Sdk="Microsoft.NET.Sdk" TreatAsLocalProperty="Configuration"',
    'Sdk="Microsoft.NET.Sdk" xmlns="urn:other"',
])
def test_project_attributes_other_than_sdk_are_refused(attributes: str) -> None:
    with pytest.raises(LockedHomeBuildError):
        _check_msbuild_xml(_project("", attributes), NAMES)


def test_inert_properties_and_references_are_admitted() -> None:
    _check_msbuild_xml(_project(
        "<PropertyGroup Condition=\"'$(Configuration)' == 'Release'\"><Optimize>true</Optimize>"
        "<NoWarn>CS1591;CS0618</NoWarn><Description>Driver for a 4-Series (v2) system</Description></PropertyGroup>"
        '<ItemGroup><Reference Include="System.Net.Http" />'
        '<PackageReference Include="Crestron.SimplSharp.SDK.Library"><Version>2.21.157</Version></PackageReference>'
        '<EmbeddedResource Include="ExampleHome.json" /></ItemGroup>'
    ), NAMES)

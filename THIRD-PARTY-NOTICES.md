# Third-party components

OpenMcdf **3.4.0** is used unmodified for read-only OLE/CFB traversal and synthetic self-test fixtures.

- Copyright © 2010–2026 Federico Blaseotto, Jeremy Powell.
- License: [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/).
- Corresponding source: [openmcdf/openmcdf at 687fae7286167035a2a1f2c7ab39720679a187a5](https://github.com/openmcdf/openmcdf/tree/687fae7286167035a2a1f2c7ab39720679a187a5).
- Upstream license: [License.txt](https://github.com/openmcdf/openmcdf/blob/687fae7286167035a2a1f2c7ab39720679a187a5/License.txt).
- Package: [OpenMcdf 3.4.0 on NuGet](https://www.nuget.org/packages/OpenMcdf/3.4.0), pinned by the application project and `packages.lock.json`. The selected net10.0 asset has no package dependencies.

Version 3.3.0 from the earlier application preview is not imported. The upstream advisories
[GHSA-m5mp-6m6f-wpp6](https://github.com/openmcdf/openmcdf/security/advisories/GHSA-m5mp-6m6f-wpp6) and
[GHSA-gf88-675q-4hh9](https://github.com/openmcdf/openmcdf/security/advisories/GHSA-gf88-675q-4hh9)
identify 3.4.0 as patched. Check upstream advisories alongside NuGet audit results, which may lag new reports.

The application's [MIT License](LICENSE) does not replace this component's license. This source-only
work does not create a distribution. Any separately authorized distribution must retain applicable
third-party notices, the MPL text, and a way for recipients to obtain the corresponding source.

## Windows SDK projection DLLs

The release workflow copies `Microsoft.Windows.SDK.NET.dll` and `WinRT.Runtime.dll` unmodified from
the build output into the release ZIP. They come from the Windows SDK targeting pack that the .NET SDK
selects for `net10.0-windows10.0.17763.0`, not from `packages.lock.json`, so their version follows the
SDK used for the build. Check the product `deps.json` of the build actually distributed.

- Package for current main builds: [Microsoft.Windows.SDK.NET.Ref 10.0.17763.87](https://www.nuget.org/packages/Microsoft.Windows.SDK.NET.Ref/10.0.17763.87),
  resolved by the .NET 11.0.100 SDK. It carries `Microsoft.Windows.SDK.NET.dll` 10.0.17763.86 and
  `WinRT.Runtime.dll` 2.3.1.54291.
- The published 0.14.0-preview.1 ZIP was built with an earlier SDK. Its `deps.json` names
  Microsoft.Windows.SDK.NET.Ref 10.0.17763.57 (`Microsoft.Windows.SDK.NET.dll` 10.0.17763.55,
  `WinRT.Runtime.dll` 2.2.0.48161), and the notice bundled in that ZIP lists only OpenMcdf.
- License as published by the package: its nuspec declares `licenseUrl`
  [https://aka.ms/WinSDKLicenseURL](https://aka.ms/WinSDKLicenseURL) with `requireLicenseAcceptance` set
  to true, and the package contains no separate license file. This notice does not reproduce or summarize
  those terms, and they are not labeled MIT.
- `WinRT.Runtime.dll` is built from C#/WinRT, which is MIT-licensed at the commit named in each DLL's
  product version: [`ff5227a`](https://github.com/microsoft/CsWinRT/blob/ff5227a4ffca06dfa6de8ca0a5c127c04f294291/LICENSE)
  for 2.3.1.54291 and [`8649ee3`](https://github.com/microsoft/CsWinRT/blob/8649ee3eeb2445ca2a36d80d878ef60b96a6c65d/LICENSE)
  for 2.2.0.48161. The DLL ships through the SDK package, so this does not set aside the package's terms.

Microsoft's [Windows SDK REDIST list](https://learn.microsoft.com/en-us/legal/windows-sdk/redist#microsoftwindowssdknetref)
(updated 2024-10-21) covers the files included in the Microsoft.Windows.SDK.NET.Ref package and
enumerates these two DLL names under `lib/net6.0` and `lib/net8.0`. Package 10.0.17763.87 carries them
only under `lib/net9.0`, and those copies are not enumerated. Being listed is not redistribution
clearance: SDK recipient agreement remains unresolved. See [usage and distribution status](docs/distribution-status.md).

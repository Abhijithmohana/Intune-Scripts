# Intune PowerShell Starter Kit

A conservative set of Windows PowerShell scripts for Microsoft Intune Remediations, plus a zero-to-hero learning roadmap.

## Included packages

| Folder | Purpose | Type | Customize before use |
|---|---|---|---|
| `01-Service-Health` | Ensure a chosen Windows service is running with the desired startup mode | Detection + remediation | Service name and startup mode |
| `02-Registry-Value` | Enforce a machine registry value | Detection + remediation | Path, value name, type, and value |
| `03-Low-Disk-Cleanup` | Detect low system-drive space and remove only old temporary files | Detection + remediation | Thresholds and minimum file age |
| `04-Pending-Reboot-Audit` | Report common pending-reboot indicators without restarting | Detection only | Usually none |
| `05-Defender-Signature-Health` | Update stale Microsoft Defender signatures when Defender is active | Detection + remediation | Maximum age |
| `06-Local-Administrators-Audit` | Flag local Administrators members that do not match approved SID patterns | Detection only | Approved SID patterns; pilot carefully |
| `Tools` | Local test helper for a detection/remediation pair | Local tool | Paths only |

## Prerequisite

Confirm that your users and devices meet Microsoft's current Intune Remediations licensing and enrollment prerequisites before deployment.

## Start here

1. Read `Intune-Deployment-Checklist.md`.
2. Open each script and edit the clearly marked configuration block.
3. Test on a disposable Windows lab device.
4. Run PSScriptAnalyzer.
5. Deploy to a small pilot device group.
6. Review output and false positives before expanding the assignment.

## Design principles

- **Idempotent:** repeated runs do not keep changing a healthy device.
- **Detect, repair, verify:** remediation verifies the final state.
- **No forced reboot:** restart decisions stay with your update and change-management process.
- **No secrets or personal data:** script source and output are treated as administrative records.
- **Minimal scope:** scripts change only the state described by their package.
- **Policy first:** use Intune Settings Catalog, Endpoint Security, Windows Update, app deployment, or LAPS when those features already manage the setting.

## Built-in Microsoft packages worth reviewing

Microsoft currently provides built-in Remediations for scenarios including stale Group Policy refresh and the Office Click-to-Run service. Prefer a built-in package when it matches your issue, then customize only when needed.

## Official learning and reference links

- Intune Remediations: https://learn.microsoft.com/intune/device-management/tools/deploy-remediations
- Microsoft remediation script samples: https://learn.microsoft.com/intune/device-management/tools/ref-remediation-scripts
- Intune platform PowerShell scripts: https://learn.microsoft.com/intune/device-management/tools/run-powershell-scripts-windows
- Intune Management Extension: https://learn.microsoft.com/intune/device-management/tools/management-extension-windows
- PowerShell 101: https://learn.microsoft.com/powershell/scripting/learn/ps101/00-introduction
- PowerShell documentation: https://learn.microsoft.com/powershell/
- PowerShell in VS Code: https://learn.microsoft.com/powershell/scripting/dev-cross-plat/vscode/using-vscode
- PSScriptAnalyzer: https://learn.microsoft.com/powershell/utility-modules/psscriptanalyzer/overview
- Microsoft Graph PowerShell: https://learn.microsoft.com/powershell/microsoftgraph/
- Intune automation training: https://learn.microsoft.com/training/modules/automate-endpoint-management-powershell-graph/

## Important limitations

These scripts are examples, not a substitute for your organization's security baselines, change control, testing, and rollback procedures. Hardware, language packs, security products, policies, and application behavior vary. Always pilot first.

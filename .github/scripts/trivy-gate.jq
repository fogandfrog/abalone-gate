# Keep unfixed findings in the report, but block actionable HIGH/CRITICAL
# vulnerabilities, HIGH/CRITICAL misconfigurations, and all detected secrets.
def serious: .Severity == "HIGH" or .Severity == "CRITICAL";
if .SchemaVersion != 2 or ((.Results // []) | type) != "array" then
  error("Invalid Trivy report")
else
  {
    fixable_high_critical: ([.Results[]?.Vulnerabilities[]? | select(serious and (.FixedVersion // "") != "")] | length),
    unfixed_high_critical: ([.Results[]?.Vulnerabilities[]? | select(serious and (.FixedVersion // "") == "")] | length),
    high_critical_misconfigurations: ([.Results[]?.Misconfigurations[]? | select(serious)] | length),
    secrets: ([.Results[]?.Secrets[]?] | length)
  } as $summary
  | $summary,
    (if $summary.fixable_high_critical + $summary.high_critical_misconfigurations + $summary.secrets > 0 then
      error("Trivy found blocking security findings; see the sanitized report artifact")
    else empty end)
end

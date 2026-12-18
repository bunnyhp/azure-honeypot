#!/usr/bin/env bash
# Who came to the honeypot, in the terminal.
set -euo pipefail
W=$(az monitor log-analytics workspace show -g rg-demo-sentinel -n law-demo --query customerId -o tsv)
ask() { printf '\n%s\n' "$1"; az rest --method post --resource https://api.loganalytics.io --url "https://api.loganalytics.io/v1/workspaces/$W/query" --body "{\"query\": \"$2\"}" --query 'tables[0].rows' -o tsv | column -t -s $'\t'; }
ask "attackers, visits, times they got in, commands they typed" \
  "Cowrie_CL | summarize dcount(src_ip), dcount(session), countif(eventid == 'cowrie.login.success'), countif(eventid == 'cowrie.command.input')"
ask "from where: country, attackers, visits" \
  "Cowrie_CL | where isnotempty(src_ip) | extend c = tostring(geo_info_from_ip_address(src_ip).country) | summarize a = dcount(src_ip), v = dcount(session) by c | order by v desc | take 12"
ask "the last ten who got in: time, country, name and password they used, first command" \
  "Cowrie_CL | where eventid in ('cowrie.login.success', 'cowrie.command.input') | summarize t = min(TimeGenerated), ip = any(src_ip), u = max(username), p = max(password), c = take_anyif(input, eventid == 'cowrie.command.input') by session | top 10 by t | project format_datetime(datetime_utc_to_local(t, '$(cat /etc/timezone)'), 'MM-dd HH:mm'), tostring(geo_info_from_ip_address(ip).country), strcat(u, ' / ', p), substring(replace_regex(c, '[^ -~]+', ' '), 0, 60)"

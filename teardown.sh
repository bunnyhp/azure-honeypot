#!/usr/bin/env bash
# Delete lab resource groups. Only groups tagged purpose=demo-lab (made by guardrails.sh rg) are ever touched.
#   bash teardown.sh list              # show lab groups
#   bash teardown.sh <lab-name>        # delete rg-demo-<lab-name> after you type its name
#   bash teardown.sh all               # delete every lab group after you type DELETE ALL
#   DRY=1 bash teardown.sh ...         # print only
set -euo pipefail
run() { if [ "${DRY:-0}" = 1 ]; then printf 'DRY: %s\n' "$*"; else "$@"; fi; }
drop() {   # the Sentinel lab also has one setting outside its group
  [ "$1" != rg-demo-sentinel ] || run az monitor diagnostic-settings subscription delete --name activity-to-sentinel --yes || true
  run az group delete --name "$1" --yes --no-wait
}
labs() { az group list --tag purpose=demo-lab --query "[].name" -o tsv; }

case "${1:-}" in
list|"") labs ;;
all)
  mapfile -t G < <(labs); [ "${#G[@]}" -gt 0 ] || { echo "no lab groups"; exit 0; }
  printf '%s\n' "${G[@]}"
  read -r -p "Type DELETE ALL to delete these groups and everything in them: " a
  [ "$a" = "DELETE ALL" ] || { echo "cancelled"; exit 1; }
  for g in "${G[@]}"; do drop "$g"; done
  ;;
*)
  G="rg-demo-$1"
  labs | grep -qx "$G" || { echo "$G is not a tagged lab group"; exit 1; }
  read -r -p "Type $G to delete it and everything in it: " a
  [ "$a" = "$G" ] || { echo "cancelled"; exit 1; }
  drop "$G"
  echo "Deletion started. Check the portal in a few minutes: Cost Management should flatten."
  ;;
esac

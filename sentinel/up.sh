#!/usr/bin/env bash
# Microsoft Sentinel with a honeypot, in your own Azure subscription. Budget first, then everything in one group: rg-demo-sentinel.
#   az login --use-device-code
#   bash up.sh you@example.com          # the address for the budget mails. "Not available" error: put LOCATION=westus3 or SIZE=Standard_B1s before bash
#   bash ../teardown.sh sentinel        # deletes all of it
# Cost: about $0.42 a day for the machine, its disk and its address. Logs are free for 31 days, then at most $13 a month (0.1 GB a day, capped).
set -euo pipefail
cd "$(dirname "$0")"
! command -v bicep > /dev/null || export AZURE_BICEP_USE_BINARY_FROM_PATH=true   # otherwise az downloads a second copy
MAIL="${1:?usage: bash up.sh you@example.com}"; KEY="$HOME/.ssh/azure-lab"
az account show --query "join('', ['Subscription: ', name, '   Directory: ', tenantDefaultDomain || tenantId, '   Signed in as: ', user.name])" -o tsv
read -r -p "Is this your own subscription and never one from work? Type yes: " a; [ "$a" = yes ] || { echo stopped; exit 1; }
SIZE="${SIZE:-Standard_B2ats_v2}"; LOC="${LOCATION:-}"
ok=$(az policy assignment list --query "[?name=='sys.regionrestriction'].parameters.listOfAllowedLocations.value[]" -o tsv 2>/dev/null || true)
for r in ${ok:-eastus}; do   # a student subscription allows only some regions, and not every one of them has this machine for it
  [ -z "$LOC" ] || break
  [ -z "$(az vm list-skus --location "$r" --resource-type virtualMachines --query "[?name=='$SIZE'].name" -o tsv)" ] || LOC=$r
done
[ -n "$LOC" ] || { echo "No region of this subscription has the machine $SIZE. Put another one before bash, for example SIZE=Standard_B2als_v2"; exit 1; }
for p in OperationalInsights SecurityInsights OperationsManagement Insights Compute Network Consumption; do az provider register --namespace "Microsoft.$p" --wait -o none; done
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C azure-lab -f "$KEY"
echo "Building in $LOC, about 8 minutes"
az deployment sub create --name lab-sentinel --location "$LOC" --template-file main.bicep --parameters location="$LOC" alertEmail="$MAIL" sshKey="$(cat "$KEY.pub")" vmSize="$SIZE" -o none
for i in 1 2 3 4 5 6; do   # a new table takes some minutes until Sentinel accepts queries on it
  az deployment group create --name rules -g rg-demo-sentinel --template-file rules.bicep -o none && break
  [ "$i" = 6 ] && { echo "The rules are still missing. Run this command again in 15 minutes."; exit 1; }
  echo "Sentinel does not know the new table yet, next try in 2 minutes"; sleep 120
done
echo "Ready. The first intruder comes within minutes. Your page:"
echo "https://portal.azure.com/#@$(az account show --query 'tenantDefaultDomain || tenantId' -o tsv)/resource$(az resource list -g rg-demo-sentinel --resource-type Microsoft.Insights/workbooks --query '[0].id' -o tsv)/workbook"
echo "Delete it all with: bash ../teardown.sh sentinel"

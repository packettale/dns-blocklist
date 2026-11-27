# Source catalogs

The updater finds feeds through these producer inventories and curated directories:

- [AdGuard Hostlists Registry](https://github.com/AdguardTeam/HostlistsRegistry)
- [Firebog](https://firebog.net/)
- [Safing / Portmaster](https://github.com/safing/intel-data/blob/master/lists/sources.yml)
- [HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists)
- [HaGeZi NRD / DGA](https://github.com/hagezi/nrd)
- [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists)
- [The Block List Project](https://github.com/blocklistproject/Lists)
- [Mullvad DNS-blocking configuration and custom lists](https://github.com/mullvad/dns-blocklists/blob/main/inventory/group_vars/all.yml)
- [AdGuard Mobile ad-server rules](https://github.com/AdguardTeam/AdguardFilters/blob/master/MobileFilter/sections/adservers.txt)

Additional security feeds and producer URLs are configured in `src/sources.mjs`. The updater includes every feed that passes its source checks. Source details and current counts are in `dist/sources.json`.

Categories follow each producer's definitions. Mixed feeds stay mixed. Tracker lists, service restrictions, newly registered domains, malicious domains and IP reputation feeds have separate categories. Alternative versions are available as individual upstream feeds.

The website and JSON exports show the sources included in the feeds. Local `reports/` files also record source checks and rejected sources; Git ignores these files.

Each upstream list keeps its own licensing terms. `NOTICE.md` credits the original producers and links to their terms.

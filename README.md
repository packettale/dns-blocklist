# packettale dns-blocklist

Domain and IP blocklists from upstream sources, organized by category. Each feed is plain text, with source attribution and statistics showing where lists overlap.

[Website and feed catalog](https://blocklist.packettale.com/) · [All categories](https://blocklist.packettale.com/feeds.md) · [Included sources](https://blocklist.packettale.com/sources.md)

## Feeds

| Feed | Domains | IPs | Domains + IPs |
| --- | --- | --- | --- |
| Default protection | [TXT](https://blocklist.packettale.com/protection.domains.txt) | [TXT](https://blocklist.packettale.com/protection.ips.txt) | [TXT](https://blocklist.packettale.com/protection.txt) |
| All categories | [TXT](https://blocklist.packettale.com/domains.txt) | [TXT](https://blocklist.packettale.com/ips.txt) | [TXT](https://blocklist.packettale.com/all.txt) |
| Ads & tracking | [TXT](https://blocklist.packettale.com/groups/ads-tracking.domains.txt) | [TXT](https://blocklist.packettale.com/groups/ads-tracking.ips.txt) | [TXT](https://blocklist.packettale.com/groups/ads-tracking.txt) |

The [feed catalog](https://blocklist.packettale.com/feeds.md) has individual categories and combined feeds. All-category feeds include optional content and service blocks. See [protection bundle membership](https://blocklist.packettale.com/stats.json) for the categories in the protection feed.

Each feed has one domain or IP address per line. Entries are sorted, duplicates are removed, and the files contain no hosts-file prefixes or comments.

## Choosing feeds

Choose the categories you need. All-category feeds include service and content restrictions that can block websites and apps you use. They are not recommended for general-purpose blocking. The newly registered domains category can also include legitimate websites.

Add categories gradually and check your blocked requests if something stops working. Large feeds may exceed your device's available memory. More entries do not guarantee better protection.

The website has light and dark themes. Expand a combined feed to see its categories. Mixed-purpose upstream lists stay mixed; their entries are not split into ads, tracking and malware. Source dates show when the list changed. Individual entries may be outdated or incorrectly listed.

## Updates

The updater checks sources every 24 hours. It rebuilds feeds when accepted source data, verified source dates, feed membership or filtering policies change. If a check fails, it keeps the last validated snapshot.

Publication times use UTC. Source dates come from the original file revision or the producer's timestamp. A dash in the date column means the date could not be verified.

Use a stable feed URL for automatic refresh on your device. Automated clients can make up to 50 requests per feed, per public IP, in each five-minute window. GET and HEAD requests share this allowance. Requests over the limit receive HTTP 429 and a Retry-After interval.

## Data

[Source catalog](https://blocklist.packettale.com/sources.md) · [Statistics and checksums](https://blocklist.packettale.com/stats.json) · [Markdown reference](https://blocklist.packettale.com/full.md) · [AI index](https://blocklist.packettale.com/llms.txt)

## Self-hosting

Requires Node.js 24 or later. See the [deployment guide](deploy/README.md) and [source configuration](src/sources.mjs).

## License

The PacketTale blocklist code uses the [MIT license](LICENSE). Each upstream list keeps its own licensing terms. See [attribution and licenses](https://blocklist.packettale.com/NOTICE.md).

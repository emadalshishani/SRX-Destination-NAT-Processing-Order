# SRX Destination NAT Processing Order

A hands-on Juniper SRX lab that proves, with a flow trace, the order in which the SRX applies destination NAT, security policy lookup, and source NAT, and what that order means for how security policies must be written.

## Topology

![Destination NAT Topology](docs/images/Destination%20NAT%20Topology.svg)

## SRX Advanced NAT series

| # | Lab | Focus |
| --- | --- | --- |
| 1 | **SRX-Destination-NAT-Processing-Order** (this repository) | Destination NAT is applied before policy lookup |
| 2 | [SRX-Source-NAT-Rule-Ordering](https://github.com/emadalshishani/SRX-Source-NAT-Rule-Ordering) | Source NAT rule shadowing and rule position |
| 3 | Planned | Source NAT pools |
| 4 | Planned | Static NAT and proxy ARP |

## Project objectives

- Configure a destination NAT rule on the SRX that redirects DNS traffic from one public server to another.
- Show with a flow trace that destination NAT happens before the security policy lookup.
- Show that the security policy is matched against the translated (post-NAT) destination address.
- Prove it from both sides: the same traffic is denied when the translated address is not in the policy, and permitted once it is.
- Observe the side effect of reusing an address set in more than one policy.

## Lab environment

| Component | Details |
| --- | --- |
| Firewall | HQ Juniper SRX (`HQ`) |
| Zones | `internal` -> `branch` |
| Test host | Ubuntu PC1, `192.168.30.2` |
| Ingress interface | `ge-0/0/0.0` (zone `internal`) |
| Egress interface | `ge-0/0/1.0`, `10.10.30.1/30`, next hop `10.10.30.2` (R1-PE1) |
| Existing NAT | Source NAT only: rule-set `hq-source-nat`, rule `internal-pat` (interface PAT) |

Before this lab there was no destination NAT and no static NAT on the SRX:

```
run show security nat destination rule all
Total destination-nat rules: 0

run show security nat static rule all
Total static-nat rules: 0
```

The two security policies that matter for this lab come from the earlier policy labs:

| Sequence | Policy | Match | Action |
| --- | --- | --- | --- |
| 2 | `internal-branch_ubuntu-user-address_set_test` | sources `ubuntu-user-ip`, `HQ-VLAN10-NET`, `HQ-VLAN20-NET`; destinations `PUBLIC-DNS-SERVERS` (`8.8.8.8`, `8.8.4.4`); `junos-dns-udp`, `junos-dns-tcp` | permit |
| 3 | `internal-branch_ubuntu-user-test` | source `ubuntu-user-ip`; any destination; `junos-dns-udp`, `junos-dns-tcp` | deny |

## Design: choosing the redirect target

The idea is simple: send DNS to `8.8.8.8` (allowed by policy), translate the destination to a different address that the policy does **not** allow, and see which address the policy is matched against.

The first idea was `1.1.1.1`, but in this lab that address is configured on the loopback of the neighbouring router (R1-PE1), so it is not a real public DNS server here and would never answer a query. The redirect target is therefore `1.0.0.1`, a real public DNS server that is reachable from the lab and is not part of `PUBLIC-DNS-SERVERS`.

## Experiment 1 - Baseline before any NAT

From Ubuntu:

```
dig @8.8.8.8 google.com +short
```

The query succeeds and returns the addresses of `google.com`.

```
dig @1.0.0.1 google.com +short
;; communications error to 1.0.0.1#53: timed out
;; no servers could be reached

ping -c 3 1.0.0.1
3 packets transmitted, 3 received, 0% packet loss
```

DNS to `1.0.0.1` times out while ping works, so the address is reachable and the DNS is being blocked by policy. The SRX confirms which policy handles each destination:

```
show security match-policies from-zone internal to-zone branch source-ip 192.168.30.2 source-port 50000 destination-ip 8.8.8.8 destination-port 53 protocol udp
show security match-policies from-zone internal to-zone branch source-ip 192.168.30.2 source-port 50000 destination-ip 1.0.0.1 destination-port 53 protocol udp
```

| Destination | Matching policy | Sequence | Action |
| --- | --- | --- | --- |
| `8.8.8.8` | `internal-branch_ubuntu-user-address_set_test` | 2 | permit |
| `1.0.0.1` | `internal-branch_ubuntu-user-test` | 3 | deny |

Note: `match-policies` requires a `source-port`; without it the command returns `missing argument`. It matches the addresses you type and does not apply NAT, so it must be given the translated address when NAT is involved.

## Experiment 2 - Destination NAT, translated address not allowed

### 2.1 Configuration

```
set security nat destination pool DNS-REDIRECT address 1.0.0.1/32 port 53
set security nat destination rule-set DNAT-DNS from zone internal
set security nat destination rule-set DNAT-DNS rule redirect-dns match destination-address 8.8.8.8/32
set security nat destination rule-set DNAT-DNS rule redirect-dns match destination-port 53
set security nat destination rule-set DNAT-DNS rule redirect-dns then destination-nat pool DNS-REDIRECT
commit
```

The rule has no source match, so it applies to every host in the `internal` zone. It is removed at the end of the lab.

### 2.2 Flow trace

```
run monitor security flow file dnat_trace size 5m
run monitor security flow filter destination-port 53 protocol udp source-prefix 192.168.30.2 destination-prefix 8.8.8.8 filter2
run monitor security flow start
```

From Ubuntu:

```
dig @8.8.8.8 google.com +short
;; communications error to 8.8.8.8#53: timed out
;; no servers could be reached
```

Then on the SRX:

```
run monitor security flow stop
run show log dnat_trace | match "xlate|Policy lkup|permitted|denied|policy"
```

Key lines:

```
flow_first_rule_dst_xlate: DST xlate: 8.8.8.8(53) to 1.0.0.1(53), rule/pool id 1/1.
Policy lkup: vsys 0 zone(10:internal) -> zone(9:branch) scope:0
denied by policy internal-branch_ubuntu-user-test(11), dropping pkt
packet dropped,  policy deny.
```

What this shows:

- The destination translation (`8.8.8.8` -> `1.0.0.1`) is logged **before** the policy lookup starts.
- The policy lookup then decides on the translated address: `1.0.0.1` is not in `PUBLIC-DNS-SERVERS`, so the permit policy does not match and the traffic falls to the deny policy.
- The same DNS query to `8.8.8.8` that succeeded in the baseline now times out, although no policy changed.
- The source NAT processing lines (`flow_first_src_xlate`) are absent. The trace filter would have matched them, so the packet was dropped at the policy stage before source NAT was reached.

Rule counters:

```
run show security nat destination rule all
```

```
Destination NAT rule: redirect-dns
  Rule set                   : DNAT-DNS
  From zone                  : internal
    Destination addresses    : 8.8.8.8         - 8.8.8.8
    Destination port         : 53              - 53
  Action                     : DNS-REDIRECT
  Translation hits           : 25
    Successful sessions      : 0
  Number of sessions         : 0
```

The rule translated traffic 25 times and no session was ever created, because the policy denied every attempt.

## Experiment 3 - Allow the translated address

To prove the opposite, the translated address is added to the address set used by the permit policy. The policy itself is not changed:

```
set security address-book global address DNS-REDIRECT-TARGET 1.0.0.1/32
set security address-book global address-set PUBLIC-DNS-SERVERS address DNS-REDIRECT-TARGET
commit
```

The same test is repeated with a new trace file (`dnat_trace2`, filter `filter3`):

```
dig @8.8.8.8 google.com +short
142.250.75.206
```

Key lines:

```
flow_first_rule_dst_xlate: DST xlate: 8.8.8.8(53) to 1.0.0.1(53), rule/pool id 1/1.
Policy lkup: vsys 0 zone(10:internal) -> zone(9:branch) scope:0
permitted by policy internal-branch_ubuntu-user-address_set_test(12)
packet passed, Permitted by policy.
flow_first_src_xlate:  src nat returns status: 1, rule/pool id: 1/2, pst_nat: False, nat_eim: False.
```

What this shows:

- The sequence is the same as before: destination translation first, then policy lookup.
- This time the translated destination `1.0.0.1` is in the address set, so the permit policy `internal-branch_ubuntu-user-address_set_test` matches and the packet passes.
- After the permit decision the trace shows the source NAT processing (`flow_first_src_xlate`), which did not appear in the denied trace.

```
Translation hits           : 33
  Successful sessions      : 4
```

Sessions are now created (`Successful sessions` went from 0 to 4).

The only difference between Experiment 2 and Experiment 3 is whether `1.0.0.1` is in the address set. That proves the policy is evaluated against the translated destination, not against the `8.8.8.8` that the user typed.

Note: the `dig` answer does not show which server replied. The SRX hides the translation from both ends, so the evidence is the trace, the policy decision and the rule counters, not the DNS response.

## Side effect: shared address sets

`PUBLIC-DNS-SERVERS` is also the destination of the ICMP deny policy `internal-branch_ubuntu-user-address_set_test_ping_Deny`. Before the address was added, `ping 1.0.0.1` from Ubuntu worked (3 of 3). After:

```
ping -c 3 1.0.0.1
3 packets transmitted, 0 received, 100% packet loss
```

```
run show log messages | match RT_FLOW_SESSION_DENY | match 1.0.0.1
RT_FLOW_SESSION_DENY: session denied 192.168.30.2/19->1.0.0.1/1 0x0 icmp 1(8) internal-branch_ubuntu-user-address_set_test_ping_Deny internal branch ... Denied by policy
```

Adding one address to a shared address set changed the behaviour of a policy that was not meant to change.

## Processing order

```
Client sends          : dst 8.8.8.8:53
1. Destination NAT    : dst becomes 1.0.0.1:53
2. Route lookup
3. Security policy    : evaluated on dst 1.0.0.1
4. Source NAT         : src 192.168.30.2 becomes the egress interface address
```

This matches the order described in the Juniper documentation: static NAT and destination NAT rules are applied before the route lookup and the security policy lookup, and source NAT is applied after. Reference: [Juniper - NAT Overview](https://juniper.net/documentation/us/en/software/junos/nat/topics/topic-map/security-nat-overview.html).

### Why it matters in practice (illustrative, not tested here)

Publishing an internal server with destination NAT:

```
public address   : 203.0.113.10
internal server  : 192.168.1.10
DNAT             : 203.0.113.10 -> 192.168.1.10
```

A policy whose destination is the public address `203.0.113.10` will never match, because the policy lookup sees `192.168.1.10`. The policy must be written for the internal address.

## Key takeaways

- Destination NAT is applied before the security policy lookup, so policies must match the translated destination address.
- Source NAT is applied after the policy lookup, so policies match the original source address.
- A denied packet never reaches the source NAT stage.
- `match-policies` does not apply NAT: give it the translated address.
- When a service "has a permit policy but still does not work", check whether a destination NAT rule changes the address before the policy is evaluated.
- Address sets shared between policies change every policy that uses them.

## Verification commands

```
run show security nat destination rule all
run show security nat destination pool all
show security match-policies from-zone <from> to-zone <to> source-ip <src> source-port <port> destination-ip <dst> destination-port <port> protocol <udp|tcp>
run monitor security flow file <file> size 5m
run monitor security flow filter destination-port 53 protocol udp source-prefix <src> destination-prefix <dst> <filter-name>
run monitor security flow start
run monitor security flow stop
run show log <file> | match "xlate|Policy lkup|permitted|denied|policy"
run show log messages | match RT_FLOW_SESSION_DENY
```

## Cleanup

```
delete security nat destination
delete security address-book global address-set PUBLIC-DNS-SERVERS address DNS-REDIRECT-TARGET
delete security address-book global address DNS-REDIRECT-TARGET
commit
```

## Notes

- The first trace file was captured before the translated address was allowed, and the second after. Both use the same filter on destination `8.8.8.8`.
- The address `1.1.1.1` was not used because it is the loopback address of the neighbouring router in this lab.

## Related labs

- [SRX-Source-NAT-Rule-Ordering](https://github.com/emadalshishani/SRX-Source-NAT-Rule-Ordering) - next lab in this series.
- [SRX-Advanced-Security-Policies](https://github.com/emadalshishani/SRX-Advanced-Security-Policies) - created the Ubuntu DNS deny policy.
- [SRX-Address-Books-and-Policy-Ordering](https://github.com/emadalshishani/SRX-Address-Books-and-Policy-Ordering) - created the address sets and the DNS permit policy used here.
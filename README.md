# `TC_ACT_STOLEN` and BPF link for tc programs (tcx)

In [BPF and XDP Reference Guide][bpf-tc], in ["BPF program return
codes"][bpf-tc-return], it is explained that:

> `TC_ACT_SHOT` and `TC_ACT_STOLEN` are both similar in nature with few differences:
> `TC_ACT_SHOT` will indicate to the kernel that the `skb` was released through
> `kfree_skb()` and return `NET_XMIT_DROP` to the callers for immediate feedback,
> whereas `TC_ACT_STOLEN` will release the `skb` through `consume_skb()` and pretend to
> upper layers that the transmission was successful through `NET_XMIT_SUCCESS`.

With the introduction of the new [tcx] extension in Linux 6.6, this appears no longer to
be the case. A tc program that returns `TC_ACT_STOLEN` and is attached via tcx[^1] will
not drop any packet (the return code has no effect at all), whereas the same program
attached via the old tc qdisc infrastructure[^2] will function as described.

tcx apparently introduces its own return codes, see [`include/uapi/linux/bpf.h`] and
[`include/net/tcx.h`]:

```c
/* (Simplified) user return codes for tcx prog type.
 * A valid tcx program must return one of these defined values. All other
 * return codes are reserved for future use. Must remain compatible with
 * their TC_ACT_* counter-parts. For compatibility in behavior, unknown
 * return codes are mapped to TCX_NEXT.
 */
enum tcx_action_base {
        TCX_NEXT        = -1,
        TCX_PASS        = 0,
        TCX_DROP        = 2,
        TCX_REDIRECT    = 7,
};
```

> [!NOTE]
>
> It would seem that `TC_ACT_STOLEN` and other return codes aren't actually formally
> supported, and them "working" is merely a side effect of them being accepted by
> existing tc infrastructure. Comparing documentation for tc BPF programs:
>
> - Cilium — see above.
> - [docs.ebpf.io][ebpf-io] — "`TC_ACT_STOLEN` (4) - While defined, this action should
>   not be used and holds no particular meaning for eBPF classifiers."
> - [`man 8 tc bpf`][man-8-tc-bpf] — "Supported 32 bit action return codes from the C
>   program and their meanings ( `linux/pkt_cls.h` ) ..." (No mention of
>   `TC_ACT_STOLEN`).

[^1]: Such as using libbpf's [`bpf_program__attach_tcx`] function.
[^2]:
    Such as using libbpf's [`bpf_tc_hook_create`] and [`bpf_tc_attach`], or using [`tc
    bpf`], or directly via Netlink.

## Example

This example compares the two attachment methods and the effects of `TC_ACT_STOLEN`
versus `TC_ACT_SHOT`.

The program will attempt to drop all egress traffic to `1.1.1.1:80`. The intention is to
simulate packet loss as realistically as possible.

`curl` will be used to establish a TCP connection.

### `TC_ACT_STOLEN`, attach via tc

```
$ curl --head -v http://1.1.1.1:80
*   Trying 1.1.1.1:80...
* connect to 1.1.1.1 port 80 failed: Connection timed out
* Failed to connect to 1.1.1.1 port 80 after 132734 ms: Couldn't connect to server
* Closing connection 0
curl: (28) Failed to connect to 1.1.1.1 port 80 after 132734 ms: Couldn't connect to server
```

```
$ sudo ./build/main --attach-via tc --action TC_ACT_STOLEN --interface eth0
using attach method tc
using action TC_ACT_STOLEN (4)
running on egress ...
(=    0.00s) TC_ACT_STOLEN 1 packet
(=    1.02s) TC_ACT_STOLEN 1 packet
(=    2.04s) TC_ACT_STOLEN 1 packet
(=    3.07s) TC_ACT_STOLEN 1 packet
(=    4.09s) TC_ACT_STOLEN 1 packet
(=    5.12s) TC_ACT_STOLEN 1 packet
(=    7.16s) TC_ACT_STOLEN 1 packet
(=   11.20s) TC_ACT_STOLEN 1 packet
(=   19.58s) TC_ACT_STOLEN 1 packet
(=   35.97s) TC_ACT_STOLEN 1 packet
(=   68.22s) TC_ACT_STOLEN 1 packet
```

Notice the exponential backoff starting from packet #6. The entire attempt took about 2
minutes to time out.

### `TC_ACT_STOLEN`, attach via _tcx_

```
$ curl --head -v http://1.1.1.1:80
*   Trying 1.1.1.1:80...
* Connected to 1.1.1.1 (1.1.1.1) port 80 (#0)
> HEAD / HTTP/1.1
> Host: 1.1.1.1
> User-Agent: curl/7.88.1
> Accept: */*
>
< HTTP/1.1 301 Moved Permanently
...
```

```
$ sudo ./build/main --attach-via tcx --action TC_ACT_STOLEN --interface eth0
using attach method tcx
using action TC_ACT_STOLEN (4)
running on egress ...
(=    0.00s) TC_ACT_STOLEN 1 packet
(=    0.17s) TC_ACT_STOLEN 1 packet
(=    0.17s) TC_ACT_STOLEN 1 packet
(=    0.34s) TC_ACT_STOLEN 1 packet
(=    0.34s) TC_ACT_STOLEN 1 packet
(=    0.51s) TC_ACT_STOLEN 1 packet
```

Evidently, the BPF program did not drop any packet.

### `TC_ACT_SHOT`, attach via tc

```
$ curl --head -v http://1.1.1.1:80
*   Trying 1.1.1.1:80...
* connect to 1.1.1.1 port 80 failed: Connection timed out
* Failed to connect to 1.1.1.1 port 80 after 6054 ms: Couldn't connect to server
* Closing connection 0
curl: (28) Failed to connect to 1.1.1.1 port 80 after 6054 ms: Couldn't connect to server
```

```
$ sudo ./build/main --attach-via tc --action TC_ACT_SHOT --interface eth0
using attach method tc
using action TC_ACT_SHOT (2)
running on egress ...
(=    0.00s) TC_ACT_SHOT 1 packet
(=    1.01s) TC_ACT_SHOT 1 packet
(=    1.52s) TC_ACT_SHOT 1 packet
(=    2.02s) TC_ACT_SHOT 1 packet
(=    2.53s) TC_ACT_SHOT 1 packet
(=    3.03s) TC_ACT_SHOT 1 packet
(=    3.53s) TC_ACT_SHOT 1 packet
(=    4.04s) TC_ACT_SHOT 1 packet
(=    4.54s) TC_ACT_SHOT 1 packet
(=    5.05s) TC_ACT_SHOT 1 packet
(=    5.55s) TC_ACT_SHOT 1 packet
```

With `TC_ACT_SHOT`, there was no backoff. The entire attempt took 6 seconds to finish,
as compared to 2 minutes when using `TC_ACT_STOLEN`, so the packet "loss" is handled
differently within the kernel (I have no idea where though).

### `TC_ACT_SHOT`, attach via _tcx_

```
$ curl --head -v http://1.1.1.1:80
*   Trying 1.1.1.1:80...
* connect to 1.1.1.1 port 80 failed: Connection timed out
* Failed to connect to 1.1.1.1 port 80 after 6093 ms: Couldn't connect to server
* Closing connection 0
curl: (28) Failed to connect to 1.1.1.1 port 80 after 6093 ms: Couldn't connect to server
```

```
$ sudo ./build/main --attach-via tcx --action TC_ACT_SHOT --interface eth0
using attach method tcx
using action TC_ACT_SHOT (2)
running on egress ...
(=    0.00s) TC_ACT_SHOT 1 packet
(=    1.05s) TC_ACT_SHOT 1 packet
(=    1.56s) TC_ACT_SHOT 1 packet
(=    2.06s) TC_ACT_SHOT 1 packet
(=    2.56s) TC_ACT_SHOT 1 packet
(=    3.07s) TC_ACT_SHOT 1 packet
(=    3.57s) TC_ACT_SHOT 1 packet
(=    4.08s) TC_ACT_SHOT 1 packet
(=    4.58s) TC_ACT_SHOT 1 packet
(=    5.09s) TC_ACT_SHOT 1 packet
(=    5.59s) TC_ACT_SHOT 1 packet
```

The behavior is identical to when attaching via tc.

## Building

This example uses [`libbpf`]. You will need `clang`, `libelf`, `zlib`, and `cmake`. See
[.devcontainer/Dockerfile](.devcontainer/Dockerfile) for a reference environment.

```sh
git submodule update --init --recursive
```

```sh
cmake -B build
make -C build
```

```sh
sudo ./build/main --help
Usage: main [OPTION...]

  -a, --action=ACTION        tc action. Either `TC_ACT_STOLEN` or `TC_ACT_SHOT`
  -i, --interface=NAME       Network interface to attach to
  -m, --attach-via=METHOD    BPF attaching method. Either `tc` or `tcx`
```

<!-- prettier-ignore-start -->

[`bpf_program__attach_tcx`]: https://docs.ebpf.io/ebpf-library/libbpf/userspace/bpf_program__attach_tcx/
[`bpf_tc_attach`]: https://docs.ebpf.io/ebpf-library/libbpf/userspace/bpf_tc_attach/
[`bpf_tc_hook_create`]: https://docs.ebpf.io/ebpf-library/libbpf/userspace/bpf_tc_hook_create/
[`include/net/tcx.h`]: https://github.com/torvalds/linux/blob/v6.16/include/net/tcx.h#L146-L160
[`include/uapi/linux/bpf.h`]: https://github.com/torvalds/linux/blob/v6.16/include/uapi/linux/bpf.h#L6441-L6452
[`libbpf`]: https://github.com/libbpf/libbpf
[`tc bpf`]: https://man7.org/linux/man-pages/man8/tc-bpf.8.html
[bpf-tc-return]: https://docs.cilium.io/en/stable/reference-guides/bpf/progtypes/#tc-traffic-control:~:text=TC%5FACT%5FSHOT%20and%20TC%5FACT%5FSTOLEN%20are%20both%20similar%20in%20nature%20with%20few%20differences
[bpf-tc]: https://docs.cilium.io/en/stable/reference-guides/bpf/progtypes/#tc-traffic-control
[ebpf-io]: https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SCHED_CLS/#direct-action
[man-8-tc-bpf]: https://man7.org/linux/man-pages/man8/tc-bpf.8.html#:~:text=Supported%2032%20bit%20action%20return%20codes%20from%20the%20C%20program%20and%20their%20meanings%20%28%20linux%2Fpkt%5Fcls%2Eh%20%29%3A
[tcx]: https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git/commit/?id=e420bed02507

<!-- prettier-ignore-end -->

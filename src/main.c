// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

#include <argp.h>
#include <bits/time.h>
#include <net/if.h>
#include <signal.h>
#include <time.h>

#include <bpf/libbpf.h>

#include "main.skel.h"

#define TC_ACT_SHOT   2
#define TC_ACT_STOLEN 4

static struct arguments {
    char* interface;
    bool  tcx;
    int   action;
} options = {.tcx = false, .action = TC_ACT_STOLEN};

#define TC_ACTION_NAME                                                         \
    options.action == TC_ACT_SHOT ? "TC_ACT_SHOT" : "TC_ACT_STOLEN"

static const struct argp_option OPTIONS[] = {
    {"interface", 'i', "NAME", 0, "Network interface to attach to", 0},
    {"attach-via", 'm', "METHOD", 0,
     "BPF attaching method. Either `tc` or `tcx`", 0},
    {"action", 'a', "ACTION", 0,
     "tc action. Either `TC_ACT_STOLEN` or `TC_ACT_SHOT`", 0},
    {}};

static error_t parse_arg(int key, char* arg, struct argp_state* state) {
    switch (key) {
    case 'i':
        options.interface = arg;
        break;
    case 'm':
        if (strcmp("tcx", arg) == 0) {
            options.tcx = true;
        } else if (strcmp("tc", arg) == 0) {
            options.tcx = false;
        } else {
            argp_error(state,
                       "-m: invalid attach method %s,"
                       " must be either tc or tcx",
                       arg);
        }
        break;
    case 'a':
        if (strcmp("TC_ACT_STOLEN", arg) == 0) {
            options.action = TC_ACT_STOLEN;
        } else if (strcmp("TC_ACT_SHOT", arg) == 0) {
            options.action = TC_ACT_SHOT;
        } else {
            argp_error(state,
                       "-a: invalid action %s,"
                       " must be either TC_ACT_STOLEN or TC_ACT_SHOT",
                       arg);
        }
        break;
    case ARGP_KEY_ARG:
        argp_usage(state);
        break;
    case ARGP_KEY_END:
        if (options.interface == NULL) {
            argp_error(state, "-i: interface name required");
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

static const struct argp argp = {
    .options = OPTIONS,
    .parser  = parse_arg,
};

static volatile bool exiting = false;

static void on_signal() { exiting = true; }

static volatile double epoch = 0;

static inline double seconds(struct timespec* ts) {
    return (double)ts->tv_sec + (double)ts->tv_nsec / 1e9;
}

static int on_event() {
    char prefix[48];

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        double diff = 0;
        if (epoch != 0) {
            diff = seconds(&ts) - epoch;
        } else {
            epoch = seconds(&ts);
        }
        sprintf(prefix, "=%8.2fs", diff);
    } else {
        sprintf(prefix, "%ld", time(NULL));
    }

    printf("(%s) %s 1 packet\n", prefix, TC_ACTION_NAME);
    return 0;
}

void tc_hook_destroy(int ifindex) {
    DECLARE_LIBBPF_OPTS(bpf_tc_hook, tc_hook_cleanup, .ifindex = ifindex,
                        .attach_point = BPF_TC_EGRESS | BPF_TC_INGRESS);
    bpf_tc_hook_destroy(&tc_hook_cleanup);
}

int main(int argc, char** argv) {
    int err;

    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err != 0) {
        goto exit;
    }

    int ifindex = (int)if_nametoindex(options.interface);
    if (errno) {
        err = errno;
        fprintf(stderr, "could not find interface: %s\n", strerror(err));
        goto exit;
    }

    printf("using attach method %s\n", options.tcx ? "tcx" : "tc");
    printf("using action %s (%d)\n", TC_ACTION_NAME, options.action);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    struct main_bpf* bpf = main_bpf__open();
    if (bpf == NULL) {
        err = -1;
        fprintf(stderr, "failed to open BPF program\n");
        goto exit;
    }

    bpf->rodata->action = options.action;

    err = main_bpf__load(bpf);
    if (err) {
        fprintf(stderr, "failed to load BPF program\n");
        goto exit;
    }

    DECLARE_LIBBPF_OPTS(bpf_tc_hook, tc_hook, .ifindex = ifindex,
                        .attach_point = BPF_TC_EGRESS);

    DECLARE_LIBBPF_OPTS(bpf_tcx_opts, tcx_opts);

    struct bpf_link* tcx_link = NULL;

    if (options.tcx) {
        tcx_link =
            bpf_program__attach_tcx(bpf->progs.drop_egress, ifindex, &tcx_opts);
        if (tcx_link == NULL) {
            err = errno;
            fprintf(stderr, "failed to attach program via tcx: %s\n",
                    strerror(err));
            goto drop_tc;
        }

    } else {
        err = bpf_tc_hook_create(&tc_hook);
        if (err && err != -EEXIST) {
            fprintf(stderr, "failed to create tc hook: %s\n", strerror(err));
            goto exit;
        }

        DECLARE_LIBBPF_OPTS(bpf_tc_opts, tc_opts, .handle = 1, .priority = 1,
                            .prog_fd = bpf_program__fd(bpf->progs.drop_egress));

        err = bpf_tc_attach(&tc_hook, &tc_opts);
        if (err) {
            fprintf(stderr, "failed to attach program via tc: %s\n",
                    strerror(err));
            goto drop_tc;
        }
    }

    struct ring_buffer* events =
        ring_buffer__new(bpf_map__fd(bpf->maps.events), on_event, NULL, NULL);
    if (events == NULL) {
        err = errno;
        fprintf(stderr, "failed to create ring buffer: %s\n", strerror(err));
        goto drop_tc;
    }

    printf("running on egress ...\n");

    while (!exiting) {
        err = ring_buffer__poll(events, 10);
        if (err == -EINTR) {
            err = 0;
            break;
        }
        if (err < 0) {
            fprintf(stderr, "error polling events: %s\n", strerror(err));
            break;
        }
    }

    ring_buffer__free(events);

drop_tc:
    if (options.tcx) {
        bpf_link__destroy(tcx_link);
    } else {
        tc_hook_destroy(ifindex);
    }

exit:
    return -err;
}

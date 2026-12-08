#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#include "../features.h"
#include "../flow.h"
#include "../flow_table.h"
#include "../time_utils.h"

static void test_timeval_diff(void)
{
    struct timeval first = {10, 250000};
    struct timeval second = {12, 750000};

    assert(timeval_diff(second, first) == 2.5);
}

static void test_flow_update(void)
{
    flow_t flow = {0};
    struct timeval first = {100, 0};
    struct timeval second = {101, 500000};

    flow_update(&flow, first, 60);
    assert(flow.packets == 1);
    assert(flow.bytes == 60);

    flow_update(&flow, second, 140);
    assert(flow.packets == 2);
    assert(flow.bytes == 200);
    assert(flow.iat_count == 1);
    assert(flow.iat_sum == 1.5);
    assert(flow.idle_count == 1);
}

static void test_normalize_and_flow_table(void)
{
    flow_table_t table;
    flow_table_init(&table);

    flow_key_t forward = {
        .src_ip = 0x0100007F,
        .dst_ip = 0x0200007F,
        .src_port = 50000,
        .dst_port = 443,
        .proto = 6
    };

    struct timeval ts = {1000, 0};
    flow_t *flow = flow_table_get_or_create(&table, &forward, &ts, 64);

    assert(flow != NULL);
    assert(flow->packets == 0);
    assert(flow->bytes == 64);

    flow_key_t reverse = {
        .src_ip = forward.dst_ip,
        .dst_ip = forward.src_ip,
        .src_port = forward.dst_port,
        .dst_port = forward.src_port,
        .proto = forward.proto
    };

    flow_t *same_flow = flow_table_get_or_create(&table, &reverse, &ts, 64);
    assert(same_flow == flow);
}

static void test_normalize_direction(void)
{
    flow_key_t key = {
        .src_ip = 0x0200007F,
        .dst_ip = 0x0100007F,
        .src_port = 443,
        .dst_port = 50000,
        .proto = 6
    };

    flow_key_t result = normalize_key(key);

    assert(result.src_ip == key.dst_ip);
    assert(result.dst_ip == key.src_ip);
    assert(result.src_port == key.dst_port);
    assert(result.dst_port == key.src_port);
}

static size_t test_count_flows(const flow_table_t *table)
{
    size_t count = 0;
    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++)
    {
        for (flow_node_t *node = table->buckets[i]; node != NULL; node = node->next)
            count++;
    }
    return count;
}

static void test_table_stress(void)
{
    flow_table_t table;
    flow_table_init(&table);

    const uint32_t number_of_flows = 5000;
    struct timeval ts = {5000, 0};

    for (uint32_t i = 0; i < number_of_flows; i++)
    {
        flow_key_t key = {
            .src_ip = 0x0100007F,
            .dst_ip = 0x0200007F,
            .src_port = (uint16_t)(10000 + i),
            .dst_port = (uint16_t)(8000 + (i % 200)),
            .proto = 6
        };

        flow_t *flow = flow_table_get_or_create(&table, &key, &ts, 100);
        assert(flow != NULL);
        flow_update(flow, ts, 100);
    }

    assert(test_count_flows(&table) == number_of_flows);

    for (uint32_t i = 0; i < number_of_flows; i += 25)
    {
        flow_key_t key = {
            .src_ip = 0x0200007F,
            .dst_ip = 0x0100007F,
            .src_port = (uint16_t)(8000 + (i % 200)),
            .dst_port = (uint16_t)(10000 + i),
            .proto = 6
        };

        assert(flow_table_get_or_create(&table, &key, &ts, 0) != NULL);
    }

    assert(test_count_flows(&table) == number_of_flows);
}

static void test_active_timeout_expiration(void)
{
    flow_table_t table;
    flow_table_init(&table);

    flow_key_t key = {
        .src_ip = 0x0100007F,
        .dst_ip = 0x0200007F,
        .src_port = 12345,
        .dst_port = 443,
        .proto = 6
    };

    struct timeval first = {100, 0};
    flow_t *flow = flow_table_get_or_create(&table, &key, &first, 60);
    flow_update(flow, first, 60);

    struct timeval last = {106, 0};
    flow_update(flow, last, 60);

    flow_table_expire(&table, &last);

    assert(test_count_flows(&table) == 0);
}

static void test_idle_timeout_expiration(void)
{
    flow_table_t table;
    flow_table_init(&table);

    struct timeval now = {200, 0};

    flow_key_t inactive_key = {
        .src_ip = 0x0100007F,
        .dst_ip = 0x0200007F,
        .src_port = 10001,
        .dst_port = 443,
        .proto = 6
    };
    struct timeval inactive_ts = {180, 0};
    flow_t *inactive = flow_table_get_or_create(&table, &inactive_key, &inactive_ts, 60);
    flow_update(inactive, inactive_ts, 60);

    flow_key_t recent_key = {
        .src_ip = 0x0300007F,
        .dst_ip = 0x0400007F,
        .src_port = 10002,
        .dst_port = 443,
        .proto = 6
    };
    struct timeval recent_ts = {195, 0};
    flow_t *recent = flow_table_get_or_create(&table, &recent_key, &recent_ts, 60);
    flow_update(recent, recent_ts, 60);

    flow_table_expire(&table, &now);

    assert(test_count_flows(&table) == 1);
}

static void test_feature_extraction(void)
{
    char original_directory[1024];
    assert(getcwd(original_directory, sizeof(original_directory)) != NULL);

    char temp_directory[] = "/tmp/capture-test-XXXXXX";
    assert(mkdtemp(temp_directory) != NULL);
    assert(chdir(temp_directory) == 0);

    flow_t flow = {0};
    flow.key.src_ip = 0x0100007F;
    flow.key.dst_ip = 0x0200007F;
    flow.key.src_port = 50000;
    flow.key.dst_port = 443;
    flow.key.proto = 6;
    flow.packets = 4;
    flow.bytes = 400;
    flow.fwd_packets = 3;
    flow.bwd_packets = 1;
    flow.fwd_bytes = 300;
    flow.bwd_bytes = 100;
    flow.syn_count = 1;
    flow.ack_count = 2;
    flow.fin_count = 1;
    flow.rst_count = 0;
    flow.first_seen.tv_sec = 100;
    flow.last_seen.tv_sec = 102;

    extract_features(&flow);

    FILE *csv = fopen("train_normal.csv", "r");
    assert(csv != NULL);

    char line[2048];
    assert(fgets(line, sizeof(line), csv) != NULL);
    fclose(csv);

    char *fields[29];
    size_t field_count = 0;
    char *save = NULL;
    char *field = strtok_r(line, ",\n", &save);
    while (field != NULL && field_count < 29)
    {
        fields[field_count++] = field;
        field = strtok_r(NULL, ",\n", &save);
    }

    assert(field_count == 29);
    assert(strcmp(fields[5], "3") == 0);
    assert(strcmp(fields[6], "1") == 0);
    assert(strcmp(fields[9], "4") == 0);
    assert(strcmp(fields[10], "400") == 0);
    assert(strcmp(fields[15], "0.250000") == 0);
    assert(strcmp(fields[17], "0.500000") == 0);
    assert(strcmp(fields[18], "2.000000") == 0);
    assert(strcmp(fields[19], "2.000000") == 0);
    assert(strcmp(fields[20], "200.000000") == 0);
    assert(strcmp(fields[21], "3.000000") == 0);
    assert(strcmp(fields[22], "3.000000") == 0);
    assert(strcmp(fields[23], "100.000000") == 0);
    assert(strcmp(fields[26], "0") == 0);

    rmdir(temp_directory);
}

int main(void)
{
    test_timeval_diff();
    test_flow_update();
    test_normalize_and_flow_table();
    test_normalize_direction();
    test_table_stress();
    test_active_timeout_expiration();
    test_idle_timeout_expiration();
    test_feature_extraction();

    puts("capture: 8 tests passed");
    return 0;
}

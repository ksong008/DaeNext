# Native TCP client for the protocol matrix

Build on Linux and run the loopback checks from the workspace root.

```sh
cc -std=c11 -O3 -Wall -Wextra -Werror scripts/performance/tcp_bulk.c -o /tmp/tcp-bulk
python3 scripts/performance/test_tcp_bulk.py
```

Use a numeric IPv4 or IPv6 address and the TCP port of a controlled matrix
bulk server. The server must speak the fixed-length fixture protocol.
The last three arguments set the stream count (1–1024), bytes per stream
and overall timeout in milliseconds. Each command below transfers 256 MiB.

```sh
/tmp/tcp-bulk "$SERVER_IP" "$PORT" D 8 33554432 35000
/tmp/tcp-bulk "$SERVER_IP" "$PORT" U 8 33554432 35000
```

Every stream sends the direction byte and an unsigned 64-bit big-endian
length. Downloads validate every byte against ASCII M. Uploads send the
same pattern and require a final + byte. Connection setup and validation
count toward elapsed time. A short read, invalid data or timeout fails the
run without reporting a successful rate.

The client uses one nonblocking poll loop. Each JSON line reports verified
payload bytes, aggregate decimal Gbps, wall and client CPU seconds, and
per-stream completion times in milliseconds from the common start. Record
the CPU affinity of both processes and measure proxy CPU independently.
Inspect client CPU seconds divided by elapsed seconds for client saturation.
Keep the matrix scenarios that require an additional TLS client or timed
upload framing on their existing driver.

# @TEST-EXEC: zeek %INPUT

module all_types;

function assert_eq(given: string, expected: string)
	{
	assert given == expected, given;
	}

event zeek_init()
	{
	assert_eq(bool_to_string(T), "true");
	assert_eq(count_to_string(123), "123");
	assert_eq(int_to_string(-123), "-123");
	assert_eq(double_to_string(0.5), "0.5");
	assert_eq(enum_to_string(all_types::Enum_A), "A");
	assert_eq(enum_to_string_(TCP_RESET), "6");
	assert_eq(string_to_string("abc"), "abc");
	assert_eq(port_to_string(80/tcp), "80/Tcp");
	assert_eq(addr_to_string(127.0.0.1), "127.0.0.1");
	assert_eq(subnet_to_string(127.0.0.1/4), "112.0.0.0/4");
	assert_eq(interval_to_string(42sec), "42s");
	assert_eq(time_to_string(double_to_time(0)), "1970-01-01 0:00:00.0 +00:00:00");
	assert_eq(vec_to_string(vector(1, 2, 3)), "[1, 2, 3]");
	assert_eq(set_to_string(set(1, 2, 3)), "[2, 1, 3]");
	assert_eq(table_to_string(table([1] = 11, [2] = 22, [3] = 33)),
	    "[(2, 22), (1, 11), (3, 33)]");
	assert_eq(composite_table_to_string(table([1, 2] = 12, [3, 4] = 34)),
	    "[((1, 2), 12), ((3, 4), 34)]");
	assert_eq(pat_to_string(/abc/), "^?(abc)$?");
	assert_eq(record_to_string(all_types::Record($x=1)),
	    "Record{x: 1, y: unset}");
	assert_eq(record_to_string(all_types::Record($x=7, $y=99)),
	    "Record{x: 7, y: 99}");
	assert record_x(all_types::Record($x=42)) == 42;
	assert record_x(all_types::Record($x=42, $y=99)) == 99;
	assert_eq(conn_id_orig(conn_id($orig_h=1.2.3.4, $orig_p=1234/tcp,
	    $resp_h=5.6.7.8, $resp_p=80/tcp)), "1.2.3.4");
	assert_eq(opaque_to_string(make_opaque(4711)), "4711");

	local rec = make_record(42);
	assert rec$x == 42;
	assert !rec?$y;
	}

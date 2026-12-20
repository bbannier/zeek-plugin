# @TEST-EXEC: zeek %INPUT

module all_types;

function assert_eq(given: string, expected: string)
	{
	assert given == expected, given;
	}

type Foo: record {
	x: count;
	y: count &default=42;
};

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
	assert_eq(set_to_string(set(1, 2, 3)), "{1, 2, 3}");
	assert_eq(table_to_string(table([1] = 11, [2] = 22, [3] = 33)),
	    "{1: 11, 2: 22, 3: 33}");
	assert_eq(pat_to_string(/abc/), "^?(abc)$?");
	assert_eq(record_to_string(Foo($x=1)),
	    "all_types::Foo{x: Count(1), y: Count(42)}");
	assert_eq(opaque_to_string(make_opaque(4711)), "4711");

	local rec = make_record(42);
	assert rec$x == 42;
	assert !rec?$y;
	}

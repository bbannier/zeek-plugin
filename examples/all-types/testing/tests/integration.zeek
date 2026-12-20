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
	assert_eq(string_to_string("abc"), "abc");
	assert_eq(addr_to_string(127.0.0.1), "127.0.0.1");
	assert_eq(subnet_to_string(127.0.0.1/4), "112.0.0.0/4");
	assert_eq(interval_to_string(42sec), "42s");
	assert_eq(time_to_string(double_to_time(0)), "1970-01-01 0:00:00.0 +00:00:00");
	assert_eq(vec_to_string(vector(1, 2, 3)), "[1, 2, 3]");
	}

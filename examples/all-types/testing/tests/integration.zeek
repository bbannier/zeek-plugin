# @TEST-EXEC: zeek %INPUT

module all_types;

event zeek_init()
	{
	assert addr_to_string(127.0.0.1) == "127.0.0.1";
	assert addr_to_string([::127.0.0.1]) == "::7f00:1";
	}

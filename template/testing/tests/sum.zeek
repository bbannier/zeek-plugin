# @TEST-DOC: Check `sum` under different overflow policies.
#
# @TEST-EXEC: zeek %INPUT

module {{ zeek_module_name }};

const MAX_COUNT = 18446744073709551615;

event zeek_init()
	{
	local policy = OverflowPolicy_Check;
	assert sum(0, 0, policy)$value == 0;
	assert sum(1, 2, policy)$value == 3;
	assert !sum(MAX_COUNT, 2, policy)?$value;
	}

event zeek_init()
	{
	local policy = OverflowPolicy_Saturate;
	assert sum(0, 0, policy)$value == 0;
	assert sum(1, 2, policy)$value == 3;
	assert sum(MAX_COUNT, 2, policy)$value == MAX_COUNT;
	}

event zeek_init()
	{
	local policy = OverflowPolicy_Wrap;
	assert sum(0, 0, policy)$value == 0;
	assert sum(1, 2, policy)$value == 3;
	assert sum(MAX_COUNT, 2, policy)$value == 1;
	}

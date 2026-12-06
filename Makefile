.PHONY: all check clean
all:
	$(MAKE) -C experiments/queryable_zone

check:
	python3 tests/test_source_package.py
	$(MAKE) -C experiments/queryable_zone check
	python3 experiments/joint_selection/test_selection.py
	python3 experiments/joint_selection/test_admission.py
	python3 tests/theory/theory_sanity_checks.py

clean:
	$(MAKE) -C experiments/queryable_zone clean

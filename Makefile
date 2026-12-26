.PHONY: all pull push broadcast bench test
all: pull push broadcast
pull:
	$(MAKE) -C pull
push:
	$(MAKE) -C push
broadcast:
	$(MAKE) -C broadcast
bench:
	$(MAKE) -C pull bench
test:
	$(MAKE) -C pull test
	$(MAKE) -C push test
	$(MAKE) -C broadcast test

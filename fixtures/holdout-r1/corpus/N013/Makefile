.PHONY: all test clean

all: app

app: main.c
	$(CC) -O2 -Wall -o app main.c

test: app
	./app --self-test

clean:
	rm -f app

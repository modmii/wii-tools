PROGS = zeventig tachtig negentig tpl2ppm
PROGS += dol2elf tmd-dump zelda-cksum twintig lego-cksum

COMMON = tools.o bn.o ec.o my_getopt.o md5.o aes.o sha1.o
ZESTIG = zestig
ZESTIGL = ecc.o fs_hmac.o
DEFINES = -DLARGE_FILES -D_FILE_OFFSET_BITS=64

CC ?= gcc
CFLAGS = -Wall -W -Os -flto -Wno-unused-function -Wno-unused-result

ifneq (,$(findstring w64-mingw32,$(CC)))
	DEFINES += -D_WIN32_WINNT=0x0601 -DWINVER=0x0601
	LDFLAGS = -static
	LIBS = -ladvapi32
	EXE = .exe
endif

sha1.o: DEFINES += -DBYTE_ORDER=__BYTE_ORDER__ -DLITTLE_ENDIAN=__ORDER_LITTLE_ENDIAN__ -DBIG_ENDIAN=__ORDER_BIG_ENDIAN__

OBJS = $(patsubst %,%.o,$(PROGS) $(ZESTIG)) $(COMMON) $(ZESTIGL)
TARGETS = $(addprefix bin/,$(addsuffix $(EXE),$(PROGS) $(ZESTIG)))

all: $(TARGETS)

bin:
	mkdir -p bin

bin/%$(EXE): %.o $(COMMON) Makefile | bin
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(COMMON) $(LIBS) -o $@

bin/$(ZESTIG)$(EXE): $(ZESTIG).o $(COMMON) $(ZESTIGL) Makefile | bin
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(COMMON) $(ZESTIGL) $(LIBS) -o $@

$(OBJS): %.o: %.c tools.h Makefile
	$(CC) $(CFLAGS) $(DEFINES) -c $< -o $@

clean:
	-rm -rf $(OBJS) bin

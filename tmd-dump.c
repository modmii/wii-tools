#include <stdio.h>

#include "tools.h"

int main(int argc, char **argv)
{
	FILE *fp;
	u8 tmd[0x2000];

	if (argc != 2)
	{
		fprintf(stderr, "Usage: %s <tmd file>\n", program_name(argv[0]));
		return 1;
	}

	fp = fopen(argv[1], "rb");
	if (fp == 0)
		fatal("open %s", argv[1]);
	fread(tmd, 1, sizeof tmd, fp);
	fclose(fp);

	dump_tmd(tmd);

	return 0;
}

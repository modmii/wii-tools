// Copyright 2007,2009  Segher Boessenkool  <segher@kernel.crashing.org>
// Licensed under the terms of the GNU GPL, version 2
// http://www.gnu.org/licenses/old-licenses/gpl-2.0.txt

#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "tools.h"
#include "my_getopt.h"

static int verbose = 0;

#define MAXFILES 1000

#define ERROR(s) do { fprintf(stderr, s "\n"); exit(1); } while (0)

static u8 sd_key[16];
static u8 sd_iv[16];
static u8 md5_blanker[16];

static u32 ng_id;
static u32 ng_key_id;
static u8 ng_mac[6];
static u8 ng_priv[30];
static u8 ng_sig[60];

// Use recorded permission bytes if they're available
#define MAX_PERM_ENTRIES 1024
struct perm_entry
{
	char name[256];
	u8 perm;
};

static u32 parse_perm_file(FILE *f, struct perm_entry *table, u32 max)
{
	char line[512];
	u32 n = 0;

	while (n < max && fgets(line, sizeof line, f))
	{
		char *sp;
		unsigned int val;

		line[strcspn(line, "\r\n")] = 0;

		sp = strrchr(line, ' ');
		if (!sp)
			continue;
		*sp = 0;

		if (sscanf(sp + 1, "%x", &val) != 1)
			continue;

		snprintf(table[n].name, sizeof table[0].name, "%.255s", line);
		table[n].perm = (u8)val;
		n++;
	}

	return n;
}

static struct perm_entry perm_table[MAX_PERM_ENTRIES];
static u32 n_perm_entries;

static void load_perm_table(void)
{
	FILE *f;

	n_perm_entries = 0;

	f = fopen("###perms###.txt", "r");
	if (!f)
		return; // fall back to a default

	n_perm_entries = parse_perm_file(f, perm_table, MAX_PERM_ENTRIES);
	fclose(f);
}

static u8 lookup_perm(const char *name, u8 fallback)
{
	u32 i;

	for (i = 0; i < n_perm_entries; i++)
		if (strcmp(perm_table[i].name, name) == 0)
			return perm_table[i].perm;

	return fallback;
}

static u8 lookup_perm_near(const char *source_path, const char *name, u8 fallback)
{
	static struct perm_entry table[MAX_PERM_ENTRIES];
	char sidecar_path[512];
	const char *slash;
	FILE *f;
	u32 n, i;

	slash = strrchr(source_path, '/');
	if (slash)
		snprintf(sidecar_path, sizeof sidecar_path, "%.*s/###perms###.txt",
				 (int)(slash - source_path), source_path);
	else
		snprintf(sidecar_path, sizeof sidecar_path, "###perms###.txt");

	f = fopen(sidecar_path, "r");
	if (!f)
		return fallback;

	n = parse_perm_file(f, table, MAX_PERM_ENTRIES);
	fclose(f);

	for (i = 0; i < n; i++)
		if (strcmp(table[i].name, name) == 0)
			return table[i].perm;

	return fallback;
}

static FILE *fp;

static u8 header[0xf0c0];

static u32 n_files;
static u32 files_size;

struct file_entry
{
	u8 header[0x80];
	char src[256]; // where the file's actual bytes live on disk
};
static struct file_entry files[MAXFILES];

static int read_image(u8 *data, u32 w, u32 h, const char *name)
{
	FILE *fp;
	u32 x, y;
	u32 ww, hh;

	fp = fopen(name, "rb");
	if (!fp)
		return -1;

	if (fscanf(fp, "P6 %d %d 255", &ww, &hh) != 2)
		ERROR("bad ppm");
	if (getc(fp) != '\n')
		ERROR("bad ppm");
	if (ww != w || hh != h)
		ERROR("wrong size ppm");

	for (y = 0; y < h; y++)
		for (x = 0; x < w; x++)
		{
			u8 pix[3];
			u16 raw;
			u32 x0, x1, y0, y1, off;

			x0 = x & 3;
			x1 = x >> 2;
			y0 = y & 3;
			y1 = y >> 2;
			off = x0 + 4 * y0 + 16 * x1 + 4 * w * y1;

			if (fread(pix, 3, 1, fp) != 1)
				fatal("read %s", name);

			raw = (pix[0] & 0xf8) << 7;
			raw |= (pix[1] & 0xf8) << 2;
			raw |= (pix[2] & 0xf8) >> 3;
			raw |= 0x8000;

			wbe16(data + 2 * off, raw);
		}

	fclose(fp);
	return 0;
}

static u8 perm_from_path(const char *path)
{
	struct stat sb;
	mode_t mode;
	u8 perm;
	u32 i;

	if (stat(path, &sb))
		fatal("stat %s", display_path(path));

	perm = 0;
	mode = sb.st_mode;
	for (i = 0; i < 3; i++)
	{
		perm <<= 2;
		if (mode & 0200)
			perm |= 2;
		if (mode & 0400)
			perm |= 1;
		mode <<= 3;
	}

	return perm;
}

static u8 default_perm(const char *path)
{
#ifdef _WIN32
	(void)path;
	return 0x35; // rw-r--r--
#else
	return perm_from_path(path);
#endif
}

static void toc_or_default_name(FILE *toc, char *name, u32 name_size,
								const char *what, const char *def)
{
	if (toc)
	{
		if (!fgets(name, name_size, toc))
			fatal("reading %s file name", what);
		name[strlen(name) - 1] = 0; // get rid of linefeed
	}
	else
		snprintf(name, name_size, "%s", def);
}

static void do_file_header(u64 title_id, FILE *toc)
{
	u8 md5_calc[16];
	FILE *in;
	char name[256];
	u32 i;

	memset(header, 0, sizeof header);

	wbe64(header, title_id);
	header[0x0c] = lookup_perm(".", toc ? 0x35 : default_perm("."));
	memcpy(header + 0x0e, md5_blanker, 16);
	memcpy(header + 0x20, "WIBN", 4);
	// XXX: what about the stuff at 0x24?

	toc_or_default_name(toc, name, sizeof name, "title", "###title###");
	in = fopen(name, "rb");
	if (!in)
		fatal("open %s", display_path(name));
	if (fread(header + 0x40, 0x80, 1, in) != 1)
		fatal("read %s", display_path(name));
	fclose(in);

	toc_or_default_name(toc, name, sizeof name, "banner", "###banner###.ppm");
	if (read_image(header + 0xc0, 192, 64, name))
		fatal("open %s", display_path(name));

	toc_or_default_name(toc, name, sizeof name, "icon", "###icon###.ppm");

	if (toc)
	{
		wbe32(header + 8, 0x72a0);
		if (read_image(header + 0x60c0, 48, 48, name))
			fatal("open %s", display_path(name));
	}
	else
	{
		in = fopen(name, "rb");
		if (in)
		{
			fclose(in);
			wbe32(header + 8, 0x72a0);
			if (read_image(header + 0x60c0, 48, 48, name))
				fatal("open %s", display_path(name));
		}
		else
		{
			for (i = 0; i < 8; i++)
			{
				snprintf(name, sizeof name, "###icon%d###.ppm", i);
				if (read_image(header + 0x60c0 + 0x1200 * i, 48, 48, name))
				{
					if (i == 0)
						fatal("open %s", "###icon0###.ppm");
					else
						break;
				}
			}
			wbe32(header + 8, 0x60a0 + (i * 0x1200));
		}
	}

	md5(header, sizeof header, md5_calc);
	memcpy(header + 0x0e, md5_calc, 16);
	aes_cbc_enc(sd_key, sd_iv, header, sizeof header, header);

	if (fwrite(header, 0xf0c0, 1, fp) != 1)
		fatal("write header");
}

static void find_files_recursive(const char *path)
{
	DIR *dir;
	struct dirent *de;
	char name[256];
	u32 len;
	int is_dir;
	u8 *p;
	struct stat sb;
	u32 size;

	dir = opendir(path ? path : ".");
	if (!dir)
		fatal("opendir %s", display_path(path ? path : "."));

	while ((de = readdir(dir)))
	{
		if (strcmp(de->d_name, ".") == 0)
			continue;
		if (strcmp(de->d_name, "..") == 0)
			continue;
		if (strncmp(de->d_name, "###", 3) == 0)
			continue;

		if (path == 0)
			len = snprintf(name, sizeof name, "%s",
						   de->d_name);
		else
			len = snprintf(name, sizeof name, "%s/%s",
						   path, de->d_name);

		if (len >= sizeof name)
			ERROR("path too long");

#ifdef _WIN32
		if (stat(name, &sb))
			fatal("stat %s", display_path(name));
#else
		if (lstat(name, &sb))
			fatal("lstat %s", name);
		if (S_ISLNK(sb.st_mode))
			ERROR("not a regular file or a directory");
#endif

		is_dir = S_ISDIR(sb.st_mode);

		if (!is_dir && !S_ISREG(sb.st_mode))
			ERROR("not a regular file or a directory");

		size = is_dir ? 0 : sb.st_size;

		if (n_files >= MAXFILES)
			ERROR("too many files");

		if (strlen(name) >= 0x75)
			ERROR("filename too long");

		p = files[n_files].header;
		wbe32(p, 0x3adf17e);
		wbe32(p + 4, size);
		p[8] = lookup_perm(name, default_perm(name));
		p[0x0a] = is_dir ? 2 : 1;
		strcpy((char *)(p + 0x0b), name);
		strcpy(files[n_files].src, name);
		n_files++;
		// maybe fill up with dirt

		size = round_up(size, 0x40);
		files_size += 0x80 + size;

		if (is_dir)
			find_files_recursive(name);
	}

	if (closedir(dir))
		fatal("closedir");
}

static int compar(const void *a, const void *b)
{
	return strcmp((char *)a + 0x0b, (char *)b + 0x0b);
}

static void find_files(void)
{
	n_files = 0;
	files_size = 0;

	memset(files, 0, sizeof files);

	find_files_recursive(0);

	qsort(files, n_files, sizeof files[0], compar);
}

// XXX: encode embedded zeroes, etc.
static u32 wiggle_name(char *name)
{
	return strlen(name);
}

static void find_files_toc(FILE *toc)
{
	char line[256];
	char *name;
	u32 len;
	int is_dir;
	u8 *p;
	struct stat sb;
	u32 size;

	n_files = 0;
	files_size = 0;

	memset(files, 0, sizeof files);

	while (fgets(line, sizeof line, toc))
	{
		line[strlen(line) - 1] = 0; // get rid of linefeed

		for (name = line; *name; name++)
			if (*name == ' ')
				break;
		if (!*name)
			ERROR("no space in TOC line");
		*name = 0;
		name++;

		len = wiggle_name(name);
		if (len >= 0x75)
			ERROR("filename too long");

		if (n_files >= MAXFILES)
			ERROR("too many files");

		if (stat(line, &sb))
			fatal("stat %s", display_path(line));

		is_dir = S_ISDIR(sb.st_mode);

		size = is_dir ? 0 : sb.st_size;

		strcpy(files[n_files].src, line);

		p = files[n_files].header;
		wbe32(p, 0x3adf17e);
		wbe32(p + 4, size);
		p[8] = lookup_perm_near(line, name, 0x35); // rw-r--r--
		p[0x0a] = is_dir ? 2 : 1;
		memcpy(p + 0x0b, name, len);
		n_files++;
		// maybe fill up with dirt

		size = round_up(size, 0x40);
		files_size += 0x80 + size;

		//if (is_dir)
		//	find_files_recursive(name);
	}

	if (ferror(toc))
		fatal("reading toc");

	qsort(files, n_files, sizeof files[0], compar);
}

static void do_backup_header(u64 title_id)
{
	u8 header[0x80];

	memset(header, 0, sizeof header);

	wbe32(header, 0x70);
	wbe32(header + 4, 0x426b0001);
	wbe32(header + 8, ng_id);
	wbe32(header + 0x0c, n_files);
	wbe32(header + 0x10, files_size);
	wbe32(header + 0x1c, files_size + 0x3c0);

	wbe64(header + 0x60, title_id);
	memcpy(header + 0x68, ng_mac, 6);

	if (fwrite(header, sizeof header, 1, fp) != 1)
		fatal("write Bk header");
}

static void do_file(u32 file_no)
{
	u8 *header;
	u32 size;
	u32 rounded_size;
	u8 perm, attr, type;
	char *name;
	char *from;
	u8 *data;
	FILE *in;

	header = files[file_no].header;
	from = files[file_no].src;

	size = be32(header + 4);
	perm = header[8];
	attr = header[9];
	type = header[10];
	name = (char *)(header + 11);

	if (verbose)
		printf("file: size=%08x perm=%02x attr=%02x type=%02x name=%s\n",
			   size, perm, attr, type, name);

	if (fwrite(header, 0x80, 1, fp) != 1)
		fatal("write file header %d", file_no);

	if (type == 1)
	{
		rounded_size = round_up(size, 0x40);

		data = malloc(rounded_size);
		if (!data)
			fatal("malloc data");

		in = fopen(from, "rb");
		if (!in)
			fatal("open %s", display_path(from));
		if (fread(data, size, 1, in) != 1)
			fatal("read %s", display_path(from));
		fclose(in);

		memset(data + size, 0, rounded_size - size);

		aes_cbc_enc(sd_key, header + 0x50, data, rounded_size, data);

		if (fwrite(data, rounded_size, 1, fp) != 1)
			fatal("write file %d", file_no);

		free(data);
	}
}

static void make_ec_cert(u8 *cert, u8 *sig, char *signer, char *name, u8 *priv,
						 u32 key_id)
{
	memset(cert, 0, 0x180);
	wbe32(cert, 0x10002);
	memcpy(cert + 4, sig, 60);
	strcpy((char *)(cert + 0x80), signer);
	wbe32(cert + 0xc0, 2);
	strcpy((char *)(cert + 0xc4), name);
	wbe32(cert + 0x104, key_id);
	ec_priv_to_pub(priv, cert + 0x108);
}

static void do_sig(void)
{
	u8 sig[0x40];
	u8 ng_cert[0x180];
	u8 ap_cert[0x180];
	u8 hash[0x14];
	u8 ap_priv[30];
	u8 ap_sig[60];
	char signer[64];
	char name[64];
	u8 *data;
	u32 data_size;

	sprintf(signer, "Root-CA00000001-MS00000002");
	sprintf(name, "NG%08x", ng_id);
	make_ec_cert(ng_cert, ng_sig, signer, name, ng_priv, ng_key_id);

	memset(ap_priv, 0, sizeof ap_priv);
	ap_priv[10] = 1;

	memset(ap_sig, 81, sizeof ap_sig); // temp

	sprintf(signer, "Root-CA00000001-MS00000002-NG%08x", ng_id);
	sprintf(name, "AP%08x%08x", 1, 2);
	make_ec_cert(ap_cert, ap_sig, signer, name, ap_priv, 0);

	sha(ap_cert + 0x80, 0x100, hash);
	generate_ecdsa(ap_sig, ap_sig + 30, ng_priv, hash);
	make_ec_cert(ap_cert, ap_sig, signer, name, ap_priv, 0);

	data_size = files_size + 0x80;

	data = malloc(data_size);
	if (!data)
		fatal("malloc");
	fseek(fp, 0xf0c0, SEEK_SET);
	if (fread(data, data_size, 1, fp) != 1)
		fatal("read data for sig check");
	sha(data, data_size, hash);
	sha(hash, 20, hash);
	free(data);

	if (fseek(fp, 0, SEEK_CUR))
		fatal("fseek");

	generate_ecdsa(sig, sig + 30, ap_priv, hash);
	wbe32(sig + 60, 0x2f536969);

	if (fwrite(sig, sizeof sig, 1, fp) != 1)
		fatal("write sig");
	if (fwrite(ng_cert, sizeof ng_cert, 1, fp) != 1)
		fatal("write NG cert");
	if (fwrite(ap_cert, sizeof ap_cert, 1, fp) != 1)
		fatal("write AP cert");
}

static void usage(const char *prog)
{
	printf("Usage: %s [options] <srcdir> <data.bin>\n", program_name(prog));
	printf("Use --help for more information\n");
}

static void print_help(const char *prog)
{
	printf("Usage: %s [options] <srcdir> <data.bin>\n", program_name(prog));
	printf("Valid options:\n");
#ifdef _WIN32
	printf("  --name=NAME    Load signing keys from %%USERPROFILE%%\\.wii\\NAME\n");
#else
	printf("  --name=NAME    Load signing keys from ~/.wii/NAME\n");
#endif
	printf("  --toc=FILE     Pack from a TOC manifest instead of walking <srcdir>\n");
	printf("  --help         Display this help and exit\n");
}

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{"help", no_argument, 0, 'h'},
		{"name", required_argument, 0, 'n'},
		{"toc", required_argument, 0, 't'},
		{0, 0, 0, 0}
	};
	u64 title_id;
	u8 tmp[4];
	char wiiname[256] = "default";
	char *srcdir = 0;
	char *outpath = 0;
	FILE *toc = 0;
	u32 i;
	int c, optionindex;

	c = 0;
	while (c >= 0)
	{
		c = my_getopt_long_only(argc, argv, "-:hn:t:", options, &optionindex);
		switch (c)
		{
		case 'n':
			snprintf(wiiname, sizeof wiiname, "%s", my_optarg);
			break;
		case 't':
			toc = fopen(my_optarg, "r");
			if (!toc)
				fatal("open %s", display_path(my_optarg));
			break;
		case 'h':
			print_help(argv[0]);
			return 0;
		case '?':
			fprintf(stderr, "Invalid option -%c. Try --help\n", my_optopt);
			return 1;
		case 1:
			if (!srcdir)
				srcdir = my_optarg;
			else if (!outpath)
				outpath = my_optarg;
			else
			{
				usage(argv[0]);
				return 1;
			}
			break;
		}
	}

	if (!srcdir || !outpath)
	{
		usage(argv[0]);
		return 1;
	}

	get_key("sd-key", sd_key, 16);
	get_key("sd-iv", sd_iv, 16);
	get_key("md5-blanker", md5_blanker, 16);

	get_wii_key(wiiname, "NG-id", tmp, 4, 0);
	ng_id = be32(tmp);
	get_wii_key(wiiname, "NG-key-id", tmp, 4, 0);
	ng_key_id = be32(tmp);
	get_wii_key(wiiname, "NG-mac", ng_mac, 6, 0);
	get_wii_key(wiiname, "NG-priv", ng_priv, 30, 0);
	get_wii_key(wiiname, "NG-sig", ng_sig, 60, 0);

	if (sscanf(srcdir, "%016llx", &title_id) != 1)
		ERROR("not a correct title id");

	fp = fopen(outpath, "wb+");
	if (!fp)
		fatal("open %s", display_path(outpath));

	if (!toc)
	{
		if (chdir(srcdir))
			fatal("chdir %s", display_path(srcdir));
	}

	load_perm_table();

	do_file_header(title_id, toc);

	if (toc)
		find_files_toc(toc);
	else
		find_files();

	do_backup_header(title_id);

	for (i = 0; i < n_files; i++)
		do_file(i);

	if (!toc)
	{
		if (chdir(".."))
			fatal("chdir ..");
	}

	do_sig();

	fclose(fp);
	if (toc)
		fclose(toc);

	return 0;
}

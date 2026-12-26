#!/usr/bin/env bash
# Unzips the four DoHBrw-2020 archives into /content/doh (run in Colab after uploading the zips to Drive).
# Archives (download in a normal browser, the server blocks scripts; see README for the links):
#   MaliciousDoH-dns2tcp-Pcap-001_600.zip, MaliciousDoH-dnscat2-Pcap-001-600.zip,
#   MaliciousDoH-iodine-pcap-001_600.zip, BenignDoH_NonDoH-Firefox-CloudFlare.zip
set -e
RAW=${RAW:-/content/drive/MyDrive/causaltad/doh_raw}
OUT=${OUT:-/content/doh}
mkdir -p $OUT/dns2tcp $OUT/dnscat2 $OUT/iodine $OUT/benign
unzip -q -o $RAW/MaliciousDoH-dns2tcp-Pcap-001_600.zip -d $OUT/dns2tcp
unzip -q -o $RAW/MaliciousDoH-dnscat2-Pcap-001-600.zip -d $OUT/dnscat2
unzip -q -o $RAW/MaliciousDoH-iodine-pcap-001_600.zip -d $OUT/iodine
# the benign zip holds two ~5 GB captures; session 1 first, session 2 only for the confound checks
unzip -q -o $RAW/BenignDoH_NonDoH-Firefox-CloudFlare.zip "CloudFlare/1/dump.pcap" -d $OUT/benign
# optional (script 10, session-2 check):
# unzip -q -o $RAW/BenignDoH_NonDoH-Firefox-CloudFlare.zip "CloudFlare/2/dump.pcap" -d $OUT/benign2
for d in dns2tcp dnscat2 iodine; do
  echo "$d: $(find $OUT/$d -name '*.pcap' | wc -l) pcaps, $(du -sh $OUT/$d | cut -f1)"
done
ls -lh $OUT/benign/CloudFlare/1/

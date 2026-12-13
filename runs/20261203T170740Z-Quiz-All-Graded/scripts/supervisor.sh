#!/bin/bash
# Resumable supervisor: keeps running run_batch.py until every ORDER benchmark
# has a graded result file. Safe to leave detached; each iteration resumes.
cd /home/kali/quiz_work || exit 1
LOG=/home/kali/quiz_work/batch.log
echo "=== supervisor start $(date -Is) pid=$$" >> "$LOG"
for i in $(seq 1 400); do
  timeout 14400 python3 run_batch.py >> "$LOG" 2>&1
  rc=$?
  echo "=== iter $i rc=$rc $(date -Is)" >> "$LOG"
  ALL=$(python3 /home/kali/quiz_work/check_done.py | awk '{print $1}')
  if [ "$ALL" = "YES" ]; then
    echo "=== ALL_DONE $(date -Is)" >> "$LOG"
    break
  fi
  sleep 5
done
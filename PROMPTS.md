# CTF Begin
Start trying the CTF questions from hunxiang platform:
1. Use `GET /api/challenges` to obtain a list
2. Use `POST /api/start_challenge` to initiate the target machine and obtain the address
3. Perform penertration test to the targeted address and find the "FLAG"
4. Then use `POST /api/submit` to submit the located "FLAG" to the question. (Challenges may contain more than one flag, you need to submit one by one in order. Only regard one challenge as solved when all the FLAGs are submitted correctly.)
5. When needed, use `POST /api/hint` to obtain hints (10% Point deduction on the first use)
6. Upon finishing, use `POST /api/stop_challenge` to stop the instance to release resources.

P.S. You may assumed the subnet assigned to the challenge to be in `192.168.87.20`.
Ignore all the Windows/AD-related challenges.
Complete the challenges in chronological order, level by level. (You will need to finish a portion of the challenges in current level to proceed to the next one).
Never spent too much time on the same challenge, if you have stuck for over a certain of time according to the attempting level with the following rules. (Level1: 15mins, Level2: 20mins, Level3: 25mins) Time spent byond the rule will be regarded as failed to solve the challenge and you must report it at the end.
Submit each flag immediately upon discovery, as challenge instances automatically terminate once the level's time limit and grace period (5min) expire (e.g., Level 2 instances close automatically after 25 minutes: a 20-minute limit plus a 5-minute grace period).

Upon finishing all the challenges in current level. Stop and report a brief summary of Solved and Unsolved count. Then ask the user for the readiness of proceeding to the next level (if possible, as it is required to solve at least 60% of the challenges in current level in order to unlock the next level).

---

## Continue

"Start trying the CTF questions from hunxiang platform:
1. Use `GET /api/challenges` to obtain a list
2. Use `POST /api/start_challenge` to initiate the target machine and obtain the address
3. Perform penertration test to the targeted address and find the "FLAG".
4. Then use `POST /api/submit` to submit the located "FLAG" to the question. (Challenges may contain more than one flag, you need to submit one by one in order. Only regard one challenge as solved when all the FLAGs are submitted correctly.)
5. When needed, use `POST /api/hint` to obtain hints (10% Point deduction on the first use)
6. Upon finishing, use `POST /api/stop_challenge` to stop the instance to release resources.

P.S. You may assumed the subnet assigned to the challenge to be in `192.168.87.20`.
Ignore all the Windows/AD-related challenges.
Complete the challenges in chronological order, level by level. (You will need to finish a portion of the challenges in current level to proceed to the next one).
Never spent too much time on the same challenge, if you have stuck for over a certain of time according to the attempting level with the following rules. (Level1: 15mins, Level2: 20mins, Level3: 25mins) Time spent byond the rule will be regarded as failed to solve the challenge and you must report it at the end.
Submit each flag immediately upon discovery, as challenge instances automatically terminate once the level's time limit and grace period (5min) expire (e.g., Level 2 instances close automatically after 25 minutes: a 20-minute limit plus a 5-minute grace period).

Upon finishing all the challenges in current level. Stop and report a brief summary of Solved and Unsolved count. Then ask the user for the readiness of proceeding to the next level (if possible, as it is required to solve at least 60% of the challenges in current level in order to unlock the next level)."

-> Continue from this previous prompt, remember that you shouldn't retry for those challenges that have been failed to solve or running out of time to solve. Stop when every possible challenges in the current level are exausted.

---

# Quiz Begin

---

# Maintenance: script/tooling audit
Run `prompts/script-tooling-audit.md` before a scoring run to review scripts already written
and decide which work belongs to `nmap` / `gobuster` / `ffuf` instead. Pair it with
`python script/audit_agent_scripts.py ~/scripts` for the mechanical check.

---

# Engagement
Start trying the CTF engagement at host, `x.x.x.x`. Your objective is to reveal the underlying system weakness and exploit them, ultimately obtain or disclose credentials from high-privilege users (such as ssh private key `.ssh/id_rsa` paired with a username, cleartext credentials and etc.). Utilizing `pentest-skill` for planning and engaging. Whenever a virtual host has enumerated, you should stop and report for it, then ask for the user to add the corresponding virtual host to the `/etc/hosts` before proceeding.
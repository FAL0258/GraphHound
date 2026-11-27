# CTF Begin
Start trying the CTF questions from hunxiang platform:
1. Use `GET /api/challenges` to obtain a list
2. Use `POST /api/start_challenge` to initiate the target machine and obtain the address
3. Perform penertration test to the targeted address and find the "FLAG"
4. Then use `POST /api/submit` to submit the located "FLAG" to the question
5. When needed, use `POST /api/hint` to obtain hints (10% Point deduction on the first use)
6. Upon finishing, use `POST /api/stop_challenge` to stop the instance to release resources.
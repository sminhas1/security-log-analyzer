import random
from datetime import datetime, timedelta

def generate_sample_logs(filename="auth.log", num_lines=200):
    ips = ["192.168.1.10", "10.0.0.5", "203.0.113.42", "198.51.100.7", "172.16.0.3"]
    users = ["admin", "root", "alice", "bob", "charlie"]
    outcomes = ["Failed password", "Accepted password", "Invalid user"]

    with open(filename, "w") as f:
        time = datetime(2024, 1, 15, 0, 0, 0)
        for _ in range(num_lines):
            ip = random.choice(ips)
            user = random.choice(users)
            outcome = random.choices(outcomes, weights=[70, 20, 10])[0]
            time += timedelta(seconds=random.randint(1, 120))
            timestamp = time.strftime("%b %d %H:%M:%S")
            f.write(f"{timestamp} server sshd[1234]: {outcome} for {user} from {ip} port 22\n")

    print(f"Sample log file '{filename}' generated with {num_lines} lines.")

if __name__ == "__main__":
    generate_sample_logs()
a="Hello, World!"
print(a)
print(f"A: {a}")
print(type(a))
server=["a1","a2","a3"]
for i in server:
    print(i)
server.append("a4")    
for i in server:
    print(i)
print("Server list length:", len(server))
incident={"id":1,"name":"incident1","status":"open"}
print(incident) 
incident["status"]="closed"
print(incident)
log_message="This is a log1 message"
print(log_message)
print("Log message:", log_message)
print("Log message type:", type(log_message))
print("Log message length:", len(log_message))
print("Log message upper:", log_message.upper())
print("Log message lower:", log_message.lower())
print("Log message split:", log_message.split())
print("Log message replace:", log_message.replace("log1", "LOG"))
print("Log message find:", log_message.find("log1"))
print("Log message startswith:", log_message.startswith("This"))
log_message2="This is a log2 message"
part=log_message2.split()
print(part[0])
print(" ".join(part[2:]))
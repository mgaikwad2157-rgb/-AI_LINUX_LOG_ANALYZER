import json
import urllib.request

url = "http://localhost:11434/api/generate"

data = {
    "model": "qwen2.5:3b",
    "prompt": "Explain how to troubleshoot HTTP 500 errors in a Linux Tomcat production environment.",
    "stream": False
}

request_data = json.dumps(data).encode("utf-8")

req = urllib.request.Request(
    url,
    data=request_data,
    headers={"Content-Type": "application/json"}
)

try:
    with urllib.request.urlopen(req, timeout=600) as response:
        result = json.loads(response.read().decode("utf-8"))

    print("\n===== AI RESPONSE =====\n")
    print(result["response"])

except Exception as error:
    print("Error connecting to Ollama:", error)
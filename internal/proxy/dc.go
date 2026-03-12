package proxy

import "fmt"

var dcAddresses = map[int][]string{
	1: {"149.154.175.50:443"},
	2: {"149.154.167.51:443", "95.161.76.100:443"},
	3: {"149.154.175.100:443"},
	4: {"149.154.167.91:443"},
	5: {"149.154.171.5:443"},
}

func getDCAddr(dcID int) (string, error) {
	id := dcID
	if id < 0 {
		id = -id
	}
	if id == 0 {
		id = 2
	}
	addrs, ok := dcAddresses[id]
	if !ok || len(addrs) == 0 {
		return "", fmt.Errorf("unknown DC %d", dcID)
	}
	return addrs[0], nil
}

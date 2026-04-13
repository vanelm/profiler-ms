package dhcp

import (
	"net"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"profiler/internal/engine"
)

func TestExtractSignals(t *testing.T) {
	// Build a crafted DHCP DISCOVER with known options
	mac := net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}

	pkt, err := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeDiscover),
		dhcpv4.WithOption(dhcpv4.OptParameterRequestList(
			dhcpv4.OptionSubnetMask,           // 1
			dhcpv4.OptionRouter,                // 3
			dhcpv4.OptionDomainNameServer,      // 6
			dhcpv4.OptionDomainName,            // 15
			dhcpv4.GenericOptionCode(119),      // Domain Search
		)),
		dhcpv4.WithOption(dhcpv4.OptClassIdentifier("MSFT 5.0")),
		dhcpv4.WithOption(dhcpv4.OptHostName("DESKTOP-ABC123")),
	)
	if err != nil {
		t.Fatal(err)
	}

	src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 67}
	req := extractSignals(pkt, src)

	// Verify MAC
	if req.MACStr != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("mac: got %q", req.MACStr)
	}

	// Verify fingerprint (option 55 codes)
	expectedFP := "1,3,6,15,119"
	if req.DHCPFingerprint != expectedFP {
		t.Errorf("fp: got %q, want %q", req.DHCPFingerprint, expectedFP)
	}

	// Verify vendor class
	if req.DHCPVendor != "MSFT 5.0" {
		t.Errorf("vendor: got %q", req.DHCPVendor)
	}

	// Verify hostname
	if req.Hostname != "DESKTOP-ABC123" {
		t.Errorf("hostname: got %q", req.Hostname)
	}

	// Verify source IP
	if req.SourceIP != "10.0.0.1" {
		t.Errorf("source_ip: got %q", req.SourceIP)
	}
}

func TestExtractSignalsWithGiaddr(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	pkt, err := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithOption(dhcpv4.OptParameterRequestList(
			dhcpv4.OptionSubnetMask, // 1
		)),
	)
	if err != nil {
		t.Fatal(err)
	}
	pkt.GatewayIPAddr = net.IPv4(192, 168, 1, 1)

	src := &net.UDPAddr{IP: net.IPv4(10, 255, 0, 1), Port: 67}
	req := extractSignals(pkt, src)

	// giaddr should take precedence over UDP source
	if req.SourceIP != "192.168.1.1" {
		t.Errorf("source_ip: got %q, want 192.168.1.1", req.SourceIP)
	}

	if req.DHCPFingerprint != "1" {
		t.Errorf("fp: got %q", req.DHCPFingerprint)
	}
}

func TestEndToEndProfileFromPacket(t *testing.T) {
	// Set up engine with known fingerprint
	fpStore, err := engine.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer fpStore.Close()

	// Add a known fingerprint
	err = fpStore.PutUpstreamFP("1,3,6,15,119", []engine.CombinationEntry{
		{DeviceID: 10, Score: 85, DeviceName: "Windows 10", DHCPVendor: "MSFT 5.0"},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := engine.NewEngine(fpStore)

	// Create listener without PG (queries=nil)
	listener := NewListener(":0", eng, nil, nil, nil)
	_ = listener

	// Build packet
	mac := net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	pkt, err := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeDiscover),
		dhcpv4.WithOption(dhcpv4.OptParameterRequestList(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainNameServer,
			dhcpv4.OptionDomainName,
			dhcpv4.GenericOptionCode(119),
		)),
		dhcpv4.WithOption(dhcpv4.OptClassIdentifier("MSFT 5.0")),
	)
	if err != nil {
		t.Fatal(err)
	}

	src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 67}
	req := extractSignals(pkt, src)

	// Match against engine
	result, err := eng.Match(req)
	if err != nil {
		t.Fatalf("match failed: %v", err)
	}

	if result.DeviceName != "Windows 10" {
		t.Errorf("device: got %q, want Windows 10", result.DeviceName)
	}
	if result.Score != 85 {
		t.Errorf("score: got %d, want 85", result.Score)
	}
}

// Command hyperion-probe exercises an HSS as an MME, S-CSCF or 3GPP AAA server:
// attach (AIR+ULR), purge, IMS registration (UAR/MAR/SAR), Wi-Fi
// authentication (SWx MAR) and sustained load. It answers HSS-initiated
// CLR/IDR/DSR/RTR/PPR so procedures can be observed end to end.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
)

func main() {
	hss := flag.String("hss", "127.0.0.1:3868", "HSS address host:port")
	transport := flag.String("transport", "tcp", "tcp or sctp")
	host := flag.String("origin-host", "mme01.probe.test", "Origin-Host of this probe")
	realm := flag.String("origin-realm", "probe.test", "Origin-Realm of this probe")
	destRealm := flag.String("dest-realm", "", "Destination-Realm (default: derived from the IMSI's PLMN)")
	imsi := flag.String("imsi", "", "subscriber IMSI (comma separated for load)")
	plmn := flag.String("plmn", "", "serving PLMN as MCCMNC (default: the IMSI's home PLMN)")
	impu := flag.String("impu", "", "IMS public identity for ims-register")
	impi := flag.String("impi", "", "IMS private identity for ims-register (default imsi@ims domain)")
	rate := flag.Float64("rate", 5, "procedures per second for load")
	dur := flag.Duration("duration", 30*time.Second, "duration for load")
	verbose := flag.Bool("v", false, "log HSS-initiated requests")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: hyperion-probe [flags] attach|purge|ims-register|wifi-auth|load\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 || *imsi == "" {
		flag.Usage()
		os.Exit(2)
	}
	lvl := slog.LevelWarn
	if *verbose {
		lvl = slog.LevelInfo
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	node := d.NewNode(d.Config{OriginHost: *host, OriginRealm: *realm, ProductName: "hyperion-probe", Logger: log,
		Peers:  []d.PeerConfig{{Host: "*", Address: *hss, Transport: *transport, Connect: true}},
		Routes: []d.Route{{Realm: "*", Peers: []string{"*"}}}})
	ack := func(name string) d.Handler {
		return func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
			fmt.Printf("← HSS sent %s for %s\n", name, req.UserNameValue())
			return req.Answer().Result(d.ResultSuccess).Add(d.AuthSessionState.U32(1))
		}
	}
	s6a := d.AppSpec{ID: d.AppS6a, Vendor: d.Vendor3GPP}
	cx := d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}
	swx := d.AppSpec{ID: d.AppSWx, Vendor: d.Vendor3GPP}
	node.Handle(s6a, d.CmdCancelLocation, ack("Cancel-Location"))
	node.Handle(s6a, d.CmdInsertSubscriberData, ack("Insert-Subscriber-Data"))
	node.Handle(s6a, d.CmdDeleteSubscriberData, ack("Delete-Subscriber-Data"))
	node.Handle(s6a, d.CmdReset, ack("Reset"))
	node.Handle(cx, d.CmdRegistrationTermination, ack("Registration-Termination"))
	node.Handle(cx, d.CmdPushProfile, ack("Push-Profile"))
	node.Handle(swx, d.CmdRegistrationTermination, ack("SWx Registration-Termination"))
	node.Start()
	deadline := time.Now().Add(5 * time.Second)
	for node.OpenPeers() == 0 {
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "could not establish a Diameter connection to", *hss)
			os.Exit(1)
		}
		time.Sleep(25 * time.Millisecond)
	}
	p := &probe{node: node, destRealm: *destRealm, plmn: *plmn}
	ctx := context.Background()
	var err error
	switch flag.Arg(0) {
	case "attach":
		err = p.attach(ctx, *imsi, true)
	case "purge":
		err = p.purge(ctx, *imsi, true)
	case "ims-register":
		err = p.imsRegister(ctx, *imsi, *impi, *impu, true)
	case "wifi-auth":
		err = p.wifi(ctx, *imsi, true)
	case "load":
		p.load(ctx, strings.Split(*imsi, ","), *rate, *dur)
	default:
		flag.Usage()
		os.Exit(2)
	}
	time.Sleep(300 * time.Millisecond) // let HSS-initiated requests arrive
	sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	node.Close(sctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type probe struct {
	node      *d.Node
	destRealm string
	plmn      string
}

func epcRealm(imsi string) string {
	if len(imsi) < 5 {
		return "probe.test"
	}
	return fmt.Sprintf("epc.mnc0%s.mcc%s.3gppnetwork.org", imsi[3:5], imsi[:3])
}

func (p *probe) send(ctx context.Context, app, cmd uint32, imsi string, avps ...*d.AVP) (*d.Message, error) {
	m := d.NewRequest(cmd, app)
	h, r := p.node.Identity()
	dr := p.destRealm
	if dr == "" {
		dr = epcRealm(imsi)
	}
	m.Add(d.SessionID.Str(p.node.NewSessionID()), d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(app)),
		d.AuthSessionState.U32(1), d.OriginHost.Str(h), d.OriginRealm.Str(r), d.DestinationRealm.Str(dr))
	m.Add(avps...)
	ans, err := p.node.Send(ctx, m)
	if err != nil {
		return nil, err
	}
	if code, vendor, exp := ans.ResultCodes(); code < 2000 || code >= 3000 {
		kind := "Result-Code"
		if exp {
			kind = fmt.Sprintf("Experimental-Result (vendor %d)", vendor)
		}
		msg := ans.Str(d.ErrorMessage)
		return ans, fmt.Errorf("%s answered %s %d %s", d.CommandAbbrev(app, cmd, false), kind, code, msg)
	}
	return ans, nil
}

func (p *probe) servingPLMN(imsi string) []byte {
	pl := p.plmn
	if pl == "" && len(imsi) >= 5 {
		pl = imsi[:5]
	}
	b, err := auth.EncodePLMN(pl[:3], pl[3:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid PLMN", pl)
		os.Exit(2)
	}
	return b
}

func (p *probe) attach(ctx context.Context, imsi string, print bool) error {
	plmn := p.servingPLMN(imsi)
	aia, err := p.send(ctx, d.AppS6a, d.CmdAuthenticationInfo, imsi, d.UserName.Str(imsi), d.VisitedPLMNID.Raw(plmn),
		d.RequestedEUTRANAuthInfo.Group(d.NumberOfRequestedVectors.U32(1), d.ImmediateResponsePreferred.U32(1)))
	if err != nil {
		return err
	}
	v := aia.Path(d.AuthenticationInfo, d.EUTRANVector)
	if print {
		fmt.Printf("AIA  RAND %x\n     AUTN %x\n     XRES %x (KASME %d bytes)\n", v.Child(d.RAND).Bytes(), v.Child(d.AUTN).Bytes(), v.Child(d.XRES).Bytes(), len(v.Child(d.KASME).Bytes()))
	}
	ula, err := p.send(ctx, d.AppS6a, d.CmdUpdateLocation, imsi, d.UserName.Str(imsi), d.RATType.U32(1004), d.ULRFlags.U32(1<<1|1<<5),
		d.VisitedPLMNID.Raw(plmn), d.TerminalInformation.Group(d.IMEI.Str(fmt.Sprintf("35%012d", rand.IntN(1e12))), d.SoftwareVersion.Str("01")),
		d.UESRVCCCapability.U32(1))
	if err != nil {
		return err
	}
	if print {
		sd := ula.Find(d.SubscriptionData)
		fmt.Printf("ULA  attached; %d APN configuration(s), UE-AMBR %d/%d bps\n",
			len(sd.Child(d.APNConfigurationProfile).ChildrenOf(d.APNConfiguration)),
			sd.Path(d.AMBR, d.MaxRequestedBandwidthDL).Uint32(), sd.Path(d.AMBR, d.MaxRequestedBandwidthUL).Uint32())
		for _, a := range sd.Child(d.APNConfigurationProfile).ChildrenOf(d.APNConfiguration) {
			fmt.Printf("     APN %-12s ctx %d QCI %d local-breakout=%v\n", a.Child(d.ServiceSelection).String(), a.Child(d.ContextIdentifier).Uint32(),
				a.Path(d.EPSSubscribedQoSProfile, d.QoSClassIdentifier).Uint32(), a.Child(d.VPLMNDynamicAddressAllowed).Uint32() == 1)
		}
	}
	return nil
}

func (p *probe) purge(ctx context.Context, imsi string, print bool) error {
	pua, err := p.send(ctx, d.AppS6a, d.CmdPurgeUE, imsi, d.UserName.Str(imsi))
	if err == nil && print {
		fmt.Printf("PUA  flags %d\n", pua.U32(d.PUAFlags))
	}
	return err
}

func imsDomain(imsi string) string {
	return fmt.Sprintf("ims.mnc0%s.mcc%s.3gppnetwork.org", imsi[3:5], imsi[:3])
}

func (p *probe) imsRegister(ctx context.Context, imsi, impi, impu string, print bool) error {
	dom := imsDomain(imsi)
	if impi == "" {
		impi = imsi + "@" + dom
	}
	if impu == "" {
		impu = "sip:" + imsi + "@" + dom
	}
	h, _ := p.node.Identity()
	server := "sip:" + h + ":6060"
	if _, err := p.send(ctx, d.AppCx, d.CmdUserAuthorization, imsi, d.UserName.Str(impi), d.PublicIdentity.Str(impu), d.VisitedNetworkIdentifier.Str(dom)); err != nil {
		return err
	}
	maa, err := p.send(ctx, d.AppCx, d.CmdMultimediaAuth, imsi, d.UserName.Str(impi), d.PublicIdentity.Str(impu), d.SIPNumberAuthItems.U32(1),
		d.SIPAuthDataItem.Group(d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5")), d.ServerName.Str(server))
	if err != nil {
		return err
	}
	saa, err := p.send(ctx, d.AppCx, d.CmdServerAssignment, imsi, d.UserName.Str(impi), d.PublicIdentity.Str(impu), d.ServerName.Str(server),
		d.ServerAssignmentType.U32(1), d.UserDataAlreadyAvailable.U32(0))
	if err != nil {
		return err
	}
	if print {
		fmt.Printf("MAA  SIP-Authenticate %x\nSAA  registered %s; user data %d bytes\n", maa.Path(d.SIPAuthDataItem, d.SIPAuthenticate).Bytes(), impu, len(saa.Find(d.CxUserData).Bytes()))
	}
	return nil
}

func (p *probe) wifi(ctx context.Context, imsi string, print bool) error {
	nai := "6" + imsi + "@nai." + epcRealm(imsi)
	maa, err := p.send(ctx, d.AppSWx, d.CmdMultimediaAuth, imsi, d.UserName.Str(nai), d.SIPNumberAuthItems.U32(1),
		d.SIPAuthDataItem.Group(d.SIPAuthenticationScheme.Str("EAP-AKA'")), d.ANID.Str("WLAN"), d.RATType.U32(0))
	if err == nil && print {
		fmt.Printf("SWx MAA EAP-AKA' vector, CK' %d bytes\n", len(maa.Path(d.SIPAuthDataItem, d.ConfidentialityKey).Bytes()))
	}
	return err
}

func (p *probe) load(ctx context.Context, imsis []string, rate float64, dur time.Duration) {
	var ok, failed atomic.Int64
	var mu sync.Mutex
	var lat []time.Duration
	reasons := map[string]int{}
	tick := time.NewTicker(time.Duration(float64(time.Second) / rate))
	defer tick.Stop()
	end := time.After(dur)
	var wg sync.WaitGroup
	fmt.Printf("running %.1f procedures/s for %s across %d subscribers…\n", rate, dur, len(imsis))
loop:
	for {
		select {
		case <-end:
			break loop
		case <-tick.C:
			wg.Add(1)
			go func() {
				defer wg.Done()
				imsi := imsis[rand.IntN(len(imsis))]
				start := time.Now()
				var err error
				kind := ""
				switch r := rand.IntN(10); {
				case r < 6:
					kind, err = "attach", p.attach(ctx, imsi, false)
				case r < 8:
					kind, err = "ims-register", p.imsRegister(ctx, imsi, "", "", false)
				case r < 9:
					kind, err = "wifi-auth", p.wifi(ctx, imsi, false)
				default:
					kind, err = "purge", p.purge(ctx, imsi, false)
				}
				mu.Lock()
				lat = append(lat, time.Since(start))
				if err != nil {
					reasons[fmt.Sprintf("%-12s %s: %v", kind, imsi, err)]++
				}
				mu.Unlock()
				if err != nil {
					failed.Add(1)
				} else {
					ok.Add(1)
				}
			}()
		}
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(q float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(q*float64(len(lat)-1))]
	}
	fmt.Printf("done: %d succeeded, %d failed; latency p50 %s, p99 %s\n", ok.Load(), failed.Load(), pct(.5), pct(.99))
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %5d × %s\n", reasons[k], k)
	}
}

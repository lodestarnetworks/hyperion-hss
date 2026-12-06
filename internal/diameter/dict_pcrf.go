package diameter

// Gx (TS 29.212) and Rx (TS 29.214) applications and AVPs for the PCRF.
const (
	AppGx uint32 = 16777238
	AppRx uint32 = 16777236

	CmdCreditControl      uint32 = 272 // CCR/CCA
	CmdReAuth             uint32 = 258 // RAR/RAA
	CmdAA                 uint32 = 265 // AAR/AAA
	CmdSessionTermination uint32 = 275 // STR/STA
	CmdAbortSession       uint32 = 274 // ASR/ASA
)

// IETF AVPs used by Gx/Rx (RFC 7155, RFC 4006).
var (
	FramedIPAddress        = def(8, 0, "Framed-IP-Address", OctetString, mand)
	CalledStationID        = def(30, 0, "Called-Station-Id", UTF8String, mand)
	FramedIPv6Prefix       = def(97, 0, "Framed-IPv6-Prefix", OctetString, mand)
	ReAuthRequestType      = def(285, 0, "Re-Auth-Request-Type", Enumerated, mand)
	TerminationCause       = def(295, 0, "Termination-Cause", Enumerated, mand)
	CCRequestNumber        = def(415, 0, "CC-Request-Number", Unsigned32, mand)
	CCRequestType          = def(416, 0, "CC-Request-Type", Enumerated, mand)
	RatingGroup            = def(432, 0, "Rating-Group", Unsigned32, mand)
	UserEquipmentInfo      = def(458, 0, "User-Equipment-Info", Grouped, opt)
	UserEquipmentInfoType  = def(459, 0, "User-Equipment-Info-Type", Enumerated, opt)
	UserEquipmentInfoValue = def(460, 0, "User-Equipment-Info-Value", OctetString, opt)
	SGSNMCCMNC             = def(18, v3, "3GPP-SGSN-MCC-MNC", UTF8String, opt)
	UserLocationInfo3GPP   = def(22, v3, "3GPP-User-Location-Info", OctetString, opt)
)

// Gx AVPs (TS 29.212).
var (
	ChargingRuleInstall      = def(1001, v3, "Charging-Rule-Install", Grouped, mand)
	ChargingRuleRemove       = def(1002, v3, "Charging-Rule-Remove", Grouped, mand)
	ChargingRuleDefinition   = def(1003, v3, "Charging-Rule-Definition", Grouped, mand)
	ChargingRuleBaseName     = def(1004, v3, "Charging-Rule-Base-Name", UTF8String, mand)
	ChargingRuleName         = def(1005, v3, "Charging-Rule-Name", OctetString, mand)
	EventTrigger             = def(1006, v3, "Event-Trigger", Enumerated, mand)
	MeteringMethod           = def(1007, v3, "Metering-Method", Enumerated, mand)
	Offline                  = def(1008, v3, "Offline", Enumerated, mand)
	Online                   = def(1009, v3, "Online", Enumerated, mand)
	Precedence               = def(1010, v3, "Precedence", Unsigned32, mand)
	QoSInformation           = def(1016, v3, "QoS-Information", Grouped, mand)
	ChargingRuleReport       = def(1018, v3, "Charging-Rule-Report", Grouped, mand)
	PCCRuleStatus            = def(1019, v3, "PCC-Rule-Status", Enumerated, mand)
	BearerIdentifier         = def(1020, v3, "Bearer-Identifier", OctetString, mand)
	BearerControlMode        = def(1023, v3, "Bearer-Control-Mode", Enumerated, mand)
	NetworkRequestSupport    = def(1024, v3, "Network-Request-Support", Enumerated, mand)
	GuaranteedBitrateDL      = def(1025, v3, "Guaranteed-Bitrate-DL", Unsigned32, mand)
	GuaranteedBitrateUL      = def(1026, v3, "Guaranteed-Bitrate-UL", Unsigned32, mand)
	IPCANType                = def(1027, v3, "IP-CAN-Type", Enumerated, mand)
	RuleFailureCode          = def(1031, v3, "Rule-Failure-Code", Enumerated, mand)
	APNAggregateMaxBitrateDL = def(1040, v3, "APN-Aggregate-Max-Bitrate-DL", Unsigned32, opt)
	APNAggregateMaxBitrateUL = def(1041, v3, "APN-Aggregate-Max-Bitrate-UL", Unsigned32, opt)
	SessionReleaseCause      = def(1045, v3, "Session-Release-Cause", Enumerated, mand)
	DefaultEPSBearerQoS      = def(1049, v3, "Default-EPS-Bearer-QoS", Grouped, opt)
	ANGWAddress              = def(1050, v3, "AN-GW-Address", Address, opt)
	FlowInformation          = def(1058, v3, "Flow-Information", Grouped, opt)
	FlowDirection            = def(1080, v3, "Flow-Direction", Enumerated, opt)

	// Usage monitoring (TS 29.212 §5.3.57 to §5.3.60, RFC 4006 §8).
	MonitoringKey              = def(1066, v3, "Monitoring-Key", OctetString, opt)
	UsageMonitoringInformation = def(1067, v3, "Usage-Monitoring-Information", Grouped, opt)
	UsageMonitoringLevel       = def(1068, v3, "Usage-Monitoring-Level", Enumerated, opt)
	UsageMonitoringReport      = def(1069, v3, "Usage-Monitoring-Report", Enumerated, opt)
	UsageMonitoringSupport     = def(1070, v3, "Usage-Monitoring-Support", Enumerated, opt)
	CCInputOctets              = def(412, 0, "CC-Input-Octets", Unsigned64, mand)
	CCOutputOctets             = def(414, 0, "CC-Output-Octets", Unsigned64, mand)
	CCTotalOctets              = def(421, 0, "CC-Total-Octets", Unsigned64, mand)
	GrantedServiceUnit         = def(431, 0, "Granted-Service-Unit", Grouped, mand)
	UsedServiceUnit            = def(446, 0, "Used-Service-Unit", Grouped, mand)
)

// Rx AVPs (TS 29.214).
var (
	AbortCause                = def(500, v3, "Abort-Cause", Enumerated, mand)
	AFApplicationIdentifier   = def(504, v3, "AF-Application-Identifier", OctetString, mand)
	AFChargingIdentifier      = def(505, v3, "AF-Charging-Identifier", OctetString, mand)
	FlowDescription           = def(507, v3, "Flow-Description", IPFilterRule, mand)
	FlowNumber                = def(509, v3, "Flow-Number", Unsigned32, mand)
	Flows                     = def(510, v3, "Flows", Grouped, mand)
	FlowStatus                = def(511, v3, "Flow-Status", Enumerated, mand)
	FlowUsage                 = def(512, v3, "Flow-Usage", Enumerated, mand)
	SpecificAction            = def(513, v3, "Specific-Action", Enumerated, mand)
	MediaComponentDescription = def(517, v3, "Media-Component-Description", Grouped, mand)
	MediaComponentNumber      = def(518, v3, "Media-Component-Number", Unsigned32, mand)
	MediaSubComponent         = def(519, v3, "Media-Sub-Component", Grouped, mand)
	MediaType                 = def(520, v3, "Media-Type", Enumerated, mand)
	RRBandwidth               = def(521, v3, "RR-Bandwidth", Unsigned32, mand)
	RSBandwidth               = def(522, v3, "RS-Bandwidth", Unsigned32, mand)
	CodecData                 = def(524, v3, "Codec-Data", OctetString, mand)
	AFSignallingProtocol      = def(529, v3, "AF-Signalling-Protocol", Enumerated, opt)
	RxRequestType             = def(533, v3, "Rx-Request-Type", Enumerated, opt)
)

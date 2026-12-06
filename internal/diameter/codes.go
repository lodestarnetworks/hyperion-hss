package diameter

// Application identifiers.
const (
	AppCommon uint32 = 0
	AppS6a    uint32 = 16777251 // TS 29.272 S6a/S6d
	AppS13    uint32 = 16777252 // TS 29.272 S13/S13'
	AppCx     uint32 = 16777216 // TS 29.229 Cx/Dx
	AppSh     uint32 = 16777217 // TS 29.329 Sh/Dh
	AppZh     uint32 = 16777221 // TS 29.109 Zh/Zn
	AppSWx    uint32 = 16777265 // TS 29.273 SWx
	AppSLh    uint32 = 16777291 // TS 29.173 SLh
	AppS6c    uint32 = 16777312 // TS 29.338 S6c
	AppS6t    uint32 = 16777345 // TS 29.336 S6t
	AppRelay  uint32 = 0xffffffff
)

// AppName returns a short name for an application id.
func AppName(id uint32) string {
	switch id {
	case AppCommon:
		return "base"
	case AppS6a:
		return "S6a"
	case AppS13:
		return "S13"
	case AppCx:
		return "Cx"
	case AppSh:
		return "Sh"
	case AppZh:
		return "Zh"
	case AppSWx:
		return "SWx"
	case AppSLh:
		return "SLh"
	case AppS6c:
		return "S6c"
	case AppS6t:
		return "S6t"
	case AppGx:
		return "Gx"
	case AppRx:
		return "Rx"
	}
	return "app-" + itoa(id)
}

// Command codes.
const (
	CmdCapabilitiesExchange    uint32 = 257
	CmdDeviceWatchdog          uint32 = 280
	CmdDisconnectPeer          uint32 = 282
	CmdUserAuthorization       uint32 = 300     // Cx UAR/UAA
	CmdServerAssignment        uint32 = 301     // Cx/SWx SAR/SAA
	CmdLocationInfo            uint32 = 302     // Cx LIR/LIA
	CmdMultimediaAuth          uint32 = 303     // Cx/SWx/Zh MAR/MAA
	CmdRegistrationTermination uint32 = 304     // Cx/SWx RTR/RTA
	CmdPushProfile             uint32 = 305     // Cx/SWx PPR/PPA
	CmdUserData                uint32 = 306     // Sh UDR/UDA
	CmdProfileUpdate           uint32 = 307     // Sh PUR/PUA
	CmdSubscribeNotifications  uint32 = 308     // Sh SNR/SNA
	CmdPushNotification        uint32 = 309     // Sh PNR/PNA
	CmdUpdateLocation          uint32 = 316     // S6a ULR/ULA
	CmdCancelLocation          uint32 = 317     // S6a CLR/CLA
	CmdAuthenticationInfo      uint32 = 318     // S6a AIR/AIA
	CmdInsertSubscriberData    uint32 = 319     // S6a IDR/IDA
	CmdDeleteSubscriberData    uint32 = 320     // S6a DSR/DSA
	CmdPurgeUE                 uint32 = 321     // S6a PUR/PUA
	CmdReset                   uint32 = 322     // S6a RSR/RSA
	CmdNotify                  uint32 = 323     // S6a NOR/NOA
	CmdMEIdentityCheck         uint32 = 324     // S13 ECR/ECA
	CmdLCSRoutingInfo          uint32 = 8388622 // SLh RIR/RIA
	CmdSendRoutingInfoForSM    uint32 = 8388647 // S6c SRR/SRA
	CmdAlertServiceCentre      uint32 = 8388648 // S6c ALR/ALA
	CmdReportSMDeliveryStatus  uint32 = 8388649 // S6c RDR/RDA
)

// CommandAbbrev returns the conventional request/answer abbreviation.
func CommandAbbrev(app, code uint32, request bool) string {
	pick := func(r, a string) string {
		if request {
			return r
		}
		return a
	}
	switch code {
	case CmdCapabilitiesExchange:
		return pick("CER", "CEA")
	case CmdDeviceWatchdog:
		return pick("DWR", "DWA")
	case CmdDisconnectPeer:
		return pick("DPR", "DPA")
	case CmdUserAuthorization:
		return pick("UAR", "UAA")
	case CmdServerAssignment:
		return pick("SAR", "SAA")
	case CmdLocationInfo:
		return pick("LIR", "LIA")
	case CmdMultimediaAuth:
		return pick("MAR", "MAA")
	case CmdRegistrationTermination:
		return pick("RTR", "RTA")
	case CmdPushProfile:
		return pick("PPR", "PPA")
	case CmdUserData:
		return pick("UDR", "UDA")
	case CmdProfileUpdate:
		return pick("PUR", "PUA")
	case CmdSubscribeNotifications:
		return pick("SNR", "SNA")
	case CmdPushNotification:
		return pick("PNR", "PNA")
	case CmdUpdateLocation:
		return pick("ULR", "ULA")
	case CmdCancelLocation:
		return pick("CLR", "CLA")
	case CmdAuthenticationInfo:
		return pick("AIR", "AIA")
	case CmdInsertSubscriberData:
		return pick("IDR", "IDA")
	case CmdDeleteSubscriberData:
		return pick("DSR", "DSA")
	case CmdPurgeUE:
		return pick("PUR", "PUA")
	case CmdReset:
		return pick("RSR", "RSA")
	case CmdNotify:
		return pick("NOR", "NOA")
	case CmdMEIdentityCheck:
		return pick("ECR", "ECA")
	case CmdLCSRoutingInfo:
		return pick("RIR", "RIA")
	case CmdSendRoutingInfoForSM:
		return pick("SRR", "SRA")
	case CmdAlertServiceCentre:
		return pick("ALR", "ALA")
	case CmdReportSMDeliveryStatus:
		return pick("RDR", "RDA")
	case CmdCreditControl:
		return pick("CCR", "CCA")
	case CmdReAuth:
		return pick("RAR", "RAA")
	case CmdAA:
		return pick("AAR", "AAA")
	case CmdSessionTermination:
		return pick("STR", "STA")
	case CmdAbortSession:
		return pick("ASR", "ASA")
	}
	return pick("REQ-", "ANS-") + itoa(code)
}

// Base protocol result codes (RFC 6733 §7.1).
const (
	ResultSuccess                uint32 = 2001
	ResultLimitedSuccess         uint32 = 2002
	ResultCommandUnsupported     uint32 = 3001
	ResultUnableToDeliver        uint32 = 3002
	ResultRealmNotServed         uint32 = 3003
	ResultTooBusy                uint32 = 3004
	ResultLoopDetected           uint32 = 3005
	ResultRedirectIndication     uint32 = 3006
	ResultApplicationUnsupported uint32 = 3007
	ResultInvalidHdrBits         uint32 = 3008
	ResultInvalidAVPBits         uint32 = 3009
	ResultUnknownPeer            uint32 = 3010
	ResultAuthenticationRejected uint32 = 4001
	ResultOutOfSpace             uint32 = 4002
	ResultElectionLost           uint32 = 4003
	ResultAVPUnsupported         uint32 = 5001
	ResultUnknownSessionID       uint32 = 5002
	ResultAuthorizationRejected  uint32 = 5003
	ResultInvalidAVPValue        uint32 = 5004
	ResultMissingAVP             uint32 = 5005
	ResultResourcesExceeded      uint32 = 5006
	ResultContradictingAVPs      uint32 = 5007
	ResultAVPNotAllowed          uint32 = 5008
	ResultAVPOccursTooManyTimes  uint32 = 5009
	ResultNoCommonApplication    uint32 = 5010
	ResultUnsupportedVersion     uint32 = 5011
	ResultUnableToComply         uint32 = 5012
	ResultInvalidBitInHeader     uint32 = 5013
	ResultInvalidAVPLength       uint32 = 5014
	ResultInvalidMessageLength   uint32 = 5015
	ResultInvalidAVPBitCombo     uint32 = 5016
	ResultNoCommonSecurity       uint32 = 5017
	ResultUserUnknown            uint32 = 5030 // RFC 4006, used on Gx
)

// 3GPP experimental result codes.
const (
	// TS 29.229 (Cx) success codes.
	ExpFirstRegistration          uint32 = 2001
	ExpSubsequentRegistration     uint32 = 2002
	ExpUnregisteredService        uint32 = 2003
	ExpSuccessServerNameNotStored uint32 = 2004

	// TS 29.272 / 29.229 / 29.329 transient and permanent failures.
	ExpAuthenticationDataUnavailable uint32 = 4181
	ExpErrorCamelSubscriptionPresent uint32 = 4182
	ExpUserDataNotAvailable          uint32 = 4100
	ExpPriorUpdateInProgress         uint32 = 4101
	ExpErrorAbsentUser               uint32 = 5550 // TS 29.338 DIAMETER_ERROR_ABSENT_USER

	ExpErrorUserUnknown                   uint32 = 5001
	ExpErrorIdentitiesDontMatch           uint32 = 5002
	ExpErrorIdentityNotRegistered         uint32 = 5003
	ExpErrorRoamingNotAllowed             uint32 = 5004
	ExpErrorIdentityAlreadyRegistered     uint32 = 5005
	ExpErrorAuthSchemeNotSupported        uint32 = 5006
	ExpErrorInAssignmentType              uint32 = 5007
	ExpErrorTooMuchData                   uint32 = 5008
	ExpErrorNotSupportedUserData          uint32 = 5009
	ExpErrorFeatureUnsupported            uint32 = 5011
	ExpErrorServingNodeFeatureUnsupported uint32 = 5012
	ExpErrorUserDataNotRecognized         uint32 = 5100
	ExpErrorOperationNotAllowed           uint32 = 5101
	ExpErrorUserDataCannotBeRead          uint32 = 5102
	ExpErrorUserDataCannotBeModified      uint32 = 5103
	ExpErrorUserDataCannotBeNotified      uint32 = 5104
	ExpErrorTransparentDataOutOfSync      uint32 = 5105
	ExpErrorSubsDataAbsent                uint32 = 5106
	ExpErrorNoSubscriptionToData          uint32 = 5107
	ExpErrorDSAINotAvailable              uint32 = 5108
	ExpErrorUnknownEPSSubscription        uint32 = 5420
	ExpErrorRATNotAllowed                 uint32 = 5421
	ExpErrorEquipmentUnknown              uint32 = 5422
	ExpErrorUnknownServingNode            uint32 = 5423
	ExpErrorUserNoNon3GPPSubscription     uint32 = 5450 // TS 29.273
	ExpErrorUserNoAPNSubscription         uint32 = 5451
	ExpErrorRATTypeNotAllowed             uint32 = 5452
	ExpErrorUnauthorizedRequestingNetwork uint32 = 5490 // TS 29.173 / 29.338
	ExpErrorUnauthorizedRequestingEntity  uint32 = 5510 // TS 29.336
	ExpErrorAbsentUserLCS                 uint32 = 4201 // TS 29.173 (transient)
	ExpErrorIMPIUnknown                   uint32 = 5401 // TS 29.109
	ExpErrorNotAuthorized                 uint32 = 5402 // TS 29.109
	ExpErrorFacilityNotSupported          uint32 = 5552 // TS 29.338
	ExpErrorIllegalUser                   uint32 = 5553
	ExpErrorServiceNotSubscribed          uint32 = 5556
	ExpErrorServiceBarred                 uint32 = 5557
	ExpErrorMWDListFull                   uint32 = 5558
	ExpErrorInitialParameters             uint32 = 5140 // TS 29.212
	ExpIPCANSessionNotAvailable           uint32 = 5065 // TS 29.214
	ExpRequestedServiceNotAuthorized      uint32 = 5063
)

// Disconnect-Cause values (RFC 6733 §5.4.3).
const (
	DisconnectRebooting            uint32 = 0
	DisconnectBusy                 uint32 = 1
	DisconnectDoNotWantToTalkToYou uint32 = 2
)

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

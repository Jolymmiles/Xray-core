package singmux

// StartH2MuxServiceWithContext is startH2MuxServiceWithContext for the
// external tests, which import testing/presence: an internal test would make
// an import cycle through app/proxyman/inbound.
var StartH2MuxServiceWithContext = startH2MuxServiceWithContext

// OpenPresenceSMUXStream is openPresenceSMUXStream for the external tests.
var OpenPresenceSMUXStream = openPresenceSMUXStream

// Helpers of the internal tests for the external ones.
var (
	OpenH2MuxStream     = openH2MuxStream
	ReadStreamResponse  = readStreamResponse
	WriteCarrierRequest = writeCarrierRequest
	WriteStreamRequest  = writeStreamRequest
)

// ProtocolSMUX is protocolSMUX for the external tests.
const ProtocolSMUX = protocolSMUX

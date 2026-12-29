package tun

import (
	"math"
	"math/rand/v2"
	"slices"
	"sync/atomic"
	"time"
)

// The states of bbr. The last four follow each other: slower than the way takes, for what the last one has put into a
// queue and to leave some room, as fast as it takes for a few seconds, a round trip to fill it, and faster
const (
	bbrStartup = iota
	bbrDrain
	bbrProbeRTT
	bbrDown
	bbrCruise
	bbrRefill
	bbrUp
)

const (
	// how much faster than the way takes it is sent, enough in bbrStartup for twice as much every round trip
	bbrStartupGain = 2.77
	bbrDrainGain   = 0.5
	bbrDownGain    = 0.9
	bbrUpGain      = 1.25
	// bbrMargin is how much slower than that it is sent in the end, so that no queue is left
	bbrMargin = 0.99
	// bbrCwnd is how many times what fits the way can be on it, for acknowledgments that come late and together
	bbrCwnd   = 2
	bbrUpCwnd = 2.25
	// bbrRTTWindow is for how long the shortest round trip counts before it is looked for again, with half as much on
	// the way for bbrRTTProbe
	bbrRTTWindow = 10 * time.Second
	bbrRTTProbe  = 200 * time.Millisecond
	// bbrLoss is how much of what is on the way can be lost before that was too much, bbrBeta how much of the last
	// limits is left at least by a new one, bbrRoom how much of the limit is left to others
	bbrLoss = 0.02
	bbrBeta = 0.7
	bbrRoom = 0.85
	// bbrCounted is how many segments say whether too much is lost, when it was not before
	bbrCounted = 400
	// bbrFew is how many segments lost of what was on the way at once are never too many, bbrCountedFew how many of
	// those that are counted
	bbrFew        = 2
	bbrCountedFew = 5
	// bbrLeast is how many segments can always be on the way
	bbrLeast = 4
	// bbrRounds is after how many round trips more is tried at the latest, bbrSlowed after how many at the earliest, and
	// when it is sent slower since too much was lost. In between it is after bbrWait, up to a half more
	bbrRounds = 63
	bbrSlowed = 16
	bbrWait   = 2 * time.Second
	// bbrStart is how many segments are sent before any of them is acknowledged, as in QUIC. They are not sent at once
	bbrStart = 32
	// bbrStarts is how many connections with a system start with that at once. The others start as one that is not in a
	// tunnel does
	bbrStarts = 2
	// bbrHeld is for how many rounds startup waits for longer round trips to become short again. If they do not, they are
	// those of the way or its queue is full, and it is tried whether it takes bbrTryGain times as much
	bbrHeld    = 4
	bbrTryGain = 1.5
	// bbrShare is how much of what is on the way is left when a segment is lost since the queue is full, bbrShareGrowth how
	// fast that comes back, in segments per second to the third, as in CUBIC. It is no bound anymore at bbrShareFree times
	// what is on the way
	bbrShare       = 0.85
	bbrShareGrowth = 0.4
	bbrShareFree   = 4
	// bbrShareOdds is how many times as much of what comes is lost with the queue full as without one when it is lost for
	// that. With less than bbrShareFew segments on the way that can not be told
	bbrShareOdds = 2
	bbrShareFew  = 8
	// bbrShareLoss is how much of what comes has to be lost with the queue full, more than by chance, when too little came
	// without one to compare with: round trips that vary can be long all the time. With less than bbrShareMany segments on
	// the way that is not asked for, as connections that share one lose less than that of it with a full queue
	bbrShareLoss = 0.005
	bbrShareMany = 256
	// bbrQueue is how much longer a round trip has to become for that to be a queue
	bbrQueue = 3 * time.Millisecond
	// bbrUnder is how much of what is thought to arrive has to, or the way has become slower after bbrUnderRounds
	bbrUnder       = 0.6
	bbrUnderRounds = 4
	// bbrPatience is how often the time that an answer to what was sent again has can double
	bbrPatience = 6
	// bbrTries is how often the segment that is waited for is sent again before the timer of the connection counts as well
	bbrTries = 3
	// bbrKept is of how much that was sent an idle connection keeps the room for what was known then
	bbrKept = 64
	// bbrUnknown is how long a round trip takes as long as none was timed
	bbrUnknown = 100 * time.Millisecond
)

// bbr is how much a connection sends through a tunnel. A lost segment does not say there that the way is full, as many
// a way loses some for other reasons. So it is measured how fast what is sent arrives and how long the shortest round
// trip takes, and that much is sent and is on its way (BBR version 3, draft-ietf-ccwg-bbr-05). Rates are in bytes per
// second. The mu of the connection is held for all of it
type bbr struct {
	state int
	// rates are the highest rates since more was tried last and between that and the time before, rate the highest of both
	rates [2]float64
	rate  float64
	// paced is how fast startup sends, which does not become slower
	paced float64
	// slowed is the highest rate that is sent since too much was lost, until more is tried. Zero is no limit
	slowed float64
	// most is how much can be on the way before too much of it is lost, less the same as slowed is. Zero is no limit
	most, less float64
	// up is by how much most grows in this round trip, while it is what holds back what is sent
	up float64
	// tried is set while something can still be lost because more was tried, and that was not seen yet. ended is set from
	// the end of that until all of it is answered
	tried, ended bool

	// flying is what is on its way and was not sent again, from head on
	flying []flown
	head   int
	// delivered is how much has arrived, at deliveredAt. acked is what of it is acknowledged, the rest is what the
	// system says it has. firstAt is when the last of what has arrived was sent, lost how much was sent again
	delivered, acked, lost uint64
	deliveredAt, firstAt   time.Duration
	// had is how much the system had as of the last acknowledgment. It becomes less when the system has dropped some of
	// what it said it had
	had uint64
	// repairs is set by anew until all that was sent before it is acknowledged. What of that is sent again for the first
	// time then was lost before, or too large, and says nothing about how fast the way is
	repairs bool
	// limited is how much has arrived when the last has that was sent while there was too little to send, or while the
	// system took too little. idleAt is since when there is nothing to send
	limited uint64
	idleAt  time.Time
	// idle is for how long there was nothing to send in this round trip when there could have been
	idle time.Duration
	// restarted is set from when something is sent while nothing is on the way until something has arrived
	restarted bool

	// a round ends when something arrives that was sent after roundDelivered had, or when it had the time to. begun is how
	// much had arrived at roundAt, when it began, best the highest rate in it
	round          int
	roundDelivered uint64
	roundAt        time.Time
	begun          uint64
	best           float64

	// countedLost and countedArrived are from when it was last known whether too much is lost, which takes several rounds
	// of a few segments each
	countedLost, countedArrived uint64

	// full is the rate that is not exceeded by much, flat for how many rounds, filled whether startup has ended
	full   float64
	flat   int
	filled bool
	// base is the shortest round trip of data that startup compares the others with, held for how many rounds they were
	// longer, trying is set when base was set to what they have become, until the rate grows
	base   time.Duration
	held   int
	trying bool
	// under is for how many rounds much less has arrived than rate says
	under int
	// rtt is the shortest round trip, as of rttAt, low the shortest of data since then. Data often takes longer than the
	// SYN, but the first of it can also wait in the queue of others
	rtt   time.Duration
	low   time.Duration
	rttAt time.Time
	// share is how many segments can be on the way since one was lost with the queue full, so that others who fill it as
	// well get as much. It comes back to shareWas fast, and goes on from there slowly at first. shareFrom is what it was
	// at shareAt, when the last was lost that way, and shareRate the lowest rate since. Zero is no bound
	share, shareWas, shareFrom, shareRate float64
	shareAt                               time.Time
	// shareEnd is up to where was sent then. What of that is lost was in the same queue
	shareEnd uint32
	// shareLongest is how long the round trips were with the queue full
	shareLongest time.Duration
	// crowded is set when a segment was lost that way since the last acknowledgment. lostFull and cameFull are how many
	// were lost and came with the queue full in the last times that more was tried, lostElse and cameElse without one
	crowded            bool
	lostFull, lostElse float64
	cameFull, cameElse float64
	// longest are the longest round trips since more was tried last and between that and the time before, shortest the
	// shortest in a quarter of a round trip since shortestAt and in the one before
	longest, shortest [2]time.Duration
	shortestAt        time.Time
	// phaseAt is when the state began, or when bbrProbeRTT ends, which is not known until little enough is on the way.
	// phaseRound is the round of then, and wait how long it is until more is tried
	phaseAt    time.Time
	phaseRound int
	wait       time.Duration
	// before is how much could be on the way before bbrProbeRTT
	before uint32

	// starting is what this connection is counted in while there is no answer to what it has sent first, otherwise nil.
	// sends is set once it has sent something
	starting *atomic.Int32
	sends    bool

	// again is what was sent again and may be lost as well, in the order in which it was sent. There is a segment at most
	// once in it
	again []sentAgain
	timer *time.Timer
	// patience is that of what is sent again now. It grows when an answer did not come, as the way may have become longer,
	// which no answer to what was sent more than once says, until another round trip is timed (Karn's algorithm)
	patience int
}

// flown is what was sent at once, and what was known then
type flown struct {
	end, flight              uint32
	at, firstAt, deliveredAt time.Duration
	delivered, lost          uint64
	limited                  bool
}

// sentAgain is a part of what was sent, a segment at most, that was sent again
type sentAgain struct {
	start, end uint32
	at         time.Time
	// patience is how long its answer is waited for, as many times twice as long as usual, times how often it was sent
	// again since the last anew
	patience, times int
}

// pacing is how fast it is sent
func (b *bbr) pacing(c *tcpConn) float64 {
	gain := 1.0
	switch b.state {
	case bbrStartup:
		if c.srtt == 0 {
			return bbrStartupGain * float64(bbrStart*c.mss) / bbrUnknown.Seconds()
		}
		if b.paced == 0 {
			b.paced = bbrStartupGain * float64(bbrStart*c.mss) / c.srtt.Seconds()
		}
		b.paced = max(b.paced, bbrStartupGain*b.takes())
		if b.queueGrows() {
			return max(b.takes(), b.leastPace(c))
		}
		if b.trying {
			return max(bbrTryGain*b.takes(), b.leastPace(c))
		}
		return b.paced
	case bbrDrain:
		gain = bbrDrainGain
	case bbrDown:
		gain = bbrDownGain
	case bbrUp:
		gain = bbrUpGain
	}
	return max(gain*bbrMargin*b.takes(), b.leastPace(c))
}

// leastPace is how fast can always be sent
func (b *bbr) leastPace(c *tcpConn) float64 {
	return bbrLeast * float64(c.mss) / max(c.srtt, bbrUnknown).Seconds()
}

// takes is how fast the way takes what is sent
func (b *bbr) takes() float64 {
	if b.slowed != 0 {
		return min(b.rate, b.slowed)
	}
	return b.rate
}

// fits is what is on the way when it is full and nothing waits
func (b *bbr) fits() float64 {
	return b.takes() * b.rtt.Seconds()
}

// timed takes how long an acknowledgment took. waiting is set if what is sent again after a timeout has not come
func (b *bbr) timed(d time.Duration, waiting bool, now time.Time) {
	if !waiting {
		b.patience = 0
	}
	if b.rtt == 0 || d <= b.rtt || (b.state == bbrProbeRTT || b.restarted) && now.Sub(b.rttAt) > bbrRTTWindow {
		// the first one after the window counts whatever it is: the way may have become longer. What is sent after a
		// pause finds no queue of its own, so nothing has to be held back for it
		if d > b.rtt {
			b.low = 0
		}
		b.rtt, b.rttAt = max(d, time.Microsecond), now
	}
}

// written is called when there is something to send again
func (b *bbr) written(c *tcpConn, now time.Time) {
	if b.idleAt.IsZero() {
		return
	}
	pause := now.Sub(b.idleAt)
	if float64(c.space()) <= b.takes()*min(pause, c.srtt/2).Seconds()+2*float64(c.mss) {
		// there is only as much room as what has arrived in the meantime has left, and before that there was none
		return
	}
	// as long as what it could have sent since then can still go at once, nothing is missed
	rate, most := c.paying()
	missed := now.Sub(c.paidAt) - time.Duration((most-c.paid)/rate*float64(time.Second))
	b.idle += max(min(missed, pause), 0)
	if b.idle > max(tcpPace, b.rtt/8) {
		b.limited = b.delivered + uint64(c.flight()) + 1
	}
}

// sent is called when the last n bytes were sent
func (b *bbr) sent(c *tcpConn, n uint32, now time.Time) {
	at, flight := now.Sub(tcpStarted), c.flight()
	if !b.sends {
		b.sends = true
		ip := c.flow.src.Addr().As16()
		b.starting = &c.stack.starting[(ip[15]^ip[14]<<3)%byte(len(c.stack.starting))]
		if b.starting.Add(1) > bbrStarts {
			c.cwnd = min(c.cwnd, tcpStart*uint32(c.mss))
		}
	}
	if flight == n {
		b.firstAt, b.deliveredAt, b.restarted = at, at, true
	}
	if c.sndWnd < c.cwnd && flight+uint32(c.mss) > c.sndWnd {
		b.limited = b.delivered + uint64(flight)
	}
	if len(b.flying) > b.head {
		if f := &b.flying[len(b.flying)-1]; at-f.at < tcpPace/4 && f.delivered == b.delivered && f.lost == b.lost && f.limited == (b.limited != 0) {
			f.end, f.flight = c.sndNxt, flight
			return
		}
	}
	if b.head > len(b.flying)/2 {
		b.flying, b.head = append(b.flying[:0], b.flying[b.head:]...), 0
	}
	b.flying = append(b.flying, flown{c.sndNxt, flight, at, b.firstAt, b.deliveredAt, b.delivered, b.lost, b.limited != 0})
}

// arrived is called for every acknowledgment that says that something has arrived, with how much of it is
// acknowledged now
func (b *bbr) arrived(c *tcpConn, acked uint32, now time.Time) {
	b.acked += uint64(acked)
	delivered := b.acked
	for _, s := range c.sacked {
		delivered += uint64(s[1] - s[0])
	}
	news, at := uint32(0), now.Sub(tcpStarted)
	if delivered > b.had {
		news = uint32(delivered - b.had)
		b.delivered, b.deliveredAt = b.delivered+uint64(news), at
	}
	b.had = delivered
	b.repairs = b.repairs && c.recovering
	if b.limited != 0 && b.delivered >= b.limited {
		b.limited = 0
	}
	var last flown
	came := false
	for up := c.arrivedUpTo(); b.head < len(b.flying) && int32(up-b.flying[b.head].end) >= 0; b.head++ {
		last, came = b.flying[b.head], true
	}
	if b.head == len(b.flying) {
		if b.flying, b.head = b.flying[:0], 0; cap(b.flying) > bbrKept {
			// an idle connection does not keep that
			b.flying = nil
		}
	}
	if b.roundAt.IsZero() {
		b.roundAt, b.tried = now, true
	}
	rate, round := 0.0, false
	if came {
		b.started()
		b.queued(c, at-last.at, now)
		// what has arrived since that was sent was on the way as well, also when less was at that time
		b.sharing(c, max(float64(last.flight), float64(b.delivered-last.delivered))/float64(c.mss), now)
		b.firstAt = last.at
		if d := max(last.at-last.firstAt, at-last.deliveredAt); d > 0 {
			rate = float64(b.delivered-last.delivered) / d.Seconds()
		}
		if last.delivered >= b.roundDelivered {
			round = true
		}
		if rate != 0 && (rate >= b.rate || !last.limited) {
			b.rates[0] = max(b.rates[0], rate)
			b.rate = max(b.rates[0], b.rates[1])
		}
		b.best = max(b.best, rate)
	}
	// not all that was sent at once has to come at once
	b.came(c, news)
	// nothing new is sent when what is lost fills the window
	late := !round && c.srtt != 0 && now.Sub(b.roundAt) > c.srtt*3/2
	if round || late {
		b.slower(c)
	}
	if round && b.state >= bbrDown && !last.limited && b.best != 0 {
		if b.best < bbrUnder*b.takes() && !c.recovering {
			b.under++
		} else {
			b.under = 0
		}
		if b.under >= bbrUnderRounds {
			// the way has become slower
			b.rates, b.under = [2]float64{0, b.best}, 0
			b.rate = b.best
			b.enter(bbrDrain, now)
		}
	}
	if round && !last.limited && rate != 0 {
		if rate >= b.full*bbrUpGain {
			b.full, b.flat, b.held, b.trying = rate, 0, 0, false
		} else if b.state == bbrStartup && b.queueGrows() {
			if b.held++; b.held == bbrHeld {
				b.base, b.held, b.trying = b.shortest[0], 0, true
				b.flat++
			}
		} else {
			b.flat++
		}
	}
	if came {
		b.lossy(c, last, now)
	}
	if round || late {
		b.round++
		b.idle = 0
		b.roundDelivered, b.roundAt, b.begun, b.best = b.delivered, now, b.delivered, 0
	}
	b.next(c, news, round, last.limited, now)
	b.restarted = false
	b.window(c, news)
}

// queued takes how long the round trip of the last that has arrived was
func (b *bbr) queued(c *tcpConn, d time.Duration, now time.Time) {
	b.longest[0] = max(b.longest[0], d)
	if now.Sub(b.shortestAt) > c.srtt/4 {
		b.shortest, b.shortestAt = [2]time.Duration{d, b.shortest[0]}, now
	}
	b.shortest[0] = min(b.shortest[0], d)
	if b.low == 0 || d < b.low {
		b.low = d
	}
	if b.base == 0 || d < b.base {
		b.base = d
	}
}

// came counts what has arrived
func (b *bbr) came(c *tcpConn, news uint32) {
	if came := float64(news) / float64(c.mss); b.queueFull() {
		b.cameFull += came
	} else if b.queueEmpty() {
		b.cameElse += came
	}
}

// queueFull returns whether the round trips have been long for a while, for as long as they become. What is lost then
// did not fit the queue, while what a way loses for other reasons is lost at any time
func (b *bbr) queueFull() bool {
	low := max(b.low, b.rtt)
	most := max(b.longest[0], b.longest[1]) - low
	return most > max(bbrQueue, low/16) && min(b.shortest[0], b.shortest[1])-low > most/2
}

// queueGrows returns whether the last round trips of startup were longer than those before. What is sent faster than now
// only waits in a queue then, or is lost if that is short
func (b *bbr) queueGrows() bool {
	return b.base != 0 && b.shortest[0]-b.base > max(bbrQueue, b.base/16)
}

// queueEmpty returns whether a round trip was about as short as the shortest a moment ago
func (b *bbr) queueEmpty() bool {
	low := max(b.low, b.rtt)
	return min(b.shortest[0], b.shortest[1])-low < max(bbrQueue, low/16)
}

// lostNow is called when a segment that ends there is lost
func (b *bbr) lostNow(c *tcpConn, end uint32) {
	if !b.queueFull() {
		if b.queueEmpty() {
			b.lostElse++
		}
		return
	}
	b.lostFull++
	// while more is tried for the first time it is lost for that. When more is lost otherwise, less on the way does not help.
	// And when as much of what comes is, the way loses some at any time, and its round trips are long for another reason.
	// Less than one is left of what was lost otherwise when that was long ago
	fresh := b.share == 0 && !b.tried || b.share != 0 && int32(end-b.shareEnd) > 0
	more := b.lostFull > b.lostElse
	if b.lostElse >= 1 && b.fits() >= bbrShareFew*float64(c.mss) {
		more = more && b.lostFull*b.cameElse >= bbrShareOdds*b.lostElse*b.cameFull
	}
	if bbrShareLoss*b.cameElse < 2 && b.fits() >= bbrShareMany*float64(c.mss) {
		chance := bbrShareLoss * b.cameFull
		more = more && b.lostFull > chance+2*math.Sqrt(chance)
	}
	if fresh && more {
		b.crowded = true
	}
}

// sharing sets share, flight is how many segments were on the way with the last that has arrived
func (b *bbr) sharing(c *tcpConn, flight float64, now time.Time) {
	since := now.Sub(b.shareAt)
	if b.crowded {
		b.crowded = false
		if b.share != 0 {
			flight = min(flight, b.share)
		}
		if flight < b.shareWas {
			// others are taking more, so this leaves some more to them
			b.shareWas = flight * (1 + bbrShare) / 2
		} else {
			b.shareWas = flight
		}
		b.share = max(bbrShare*flight, bbrLeast)
		b.shareFrom, b.shareRate, b.shareAt = b.share, b.rate, now
		b.shareEnd, b.shareLongest = c.sndNxt, max(b.longest[0], b.longest[1])
		return
	}
	if b.share == 0 {
		return
	}
	if int32(c.sndUna-b.shareEnd) > 0 {
		// numbers half the way around count as before it
		b.shareEnd = c.sndUna
	}
	late := since.Seconds() - math.Cbrt(max(b.shareWas-b.shareFrom, 0)/bbrShareGrowth)
	// on a short way, what gives way to every loss is faster than that
	reno := b.shareFrom + 3*(1-bbrShare)/(1+bbrShare)*since.Seconds()/max(c.srtt, time.Millisecond).Seconds()
	b.share = max(b.share, b.shareWas+bbrShareGrowth*late*late*late, reno)
	b.shareRate = min(b.shareRate, b.rate)
	// nobody else is there anymore, or the way takes more than before. Without a queue some more arrives in any case, as a
	// round trip is shorter then
	alone := b.queueEmpty() && (b.share > bbrUpGain*b.shareWas+2 || b.rate > 2*b.shareRate)
	// a full queue does not become longer, but the way can
	longer := min(b.shortest[0], b.shortest[1])-b.shareLongest > max(bbrQueue, b.shareLongest/4)
	if alone || longer || b.share > bbrShareFree*max(b.rate*c.srtt.Seconds()/float64(c.mss), 2*bbrLeast) {
		b.share, b.shareWas = 0, 0
	}
}

// started is called when there is an answer to what was sent first, or never will be
func (b *bbr) started() {
	if b.starting != nil {
		b.starting.Add(-1)
		b.starting = nil
	}
}

// muchLost returns whether more than bbrLoss of what was on the way is lost, and so much more that it is not by chance:
// of a way that loses half as much on average, some round trips lose twice that
func muchLost(c *tcpConn, lost uint64, flight float64) bool {
	expected := bbrLoss * flight / float64(c.mss)
	return float64(lost)/float64(c.mss) > max(expected+2*math.Sqrt(expected), bbrFew)
}

// tooMuch returns whether that is so for all since it was last known
func (b *bbr) tooMuch(c *tcpConn) bool {
	lost, arrived := b.lost-b.countedLost, float64(b.delivered-b.countedArrived)
	much := lost > bbrCountedFew*uint64(c.mss) && muchLost(c, lost, arrived)
	if much || arrived > bbrCounted*float64(c.mss) {
		b.count()
	}
	return much
}

// count begins to count anew what is lost
func (b *bbr) count() {
	b.countedLost, b.countedArrived = b.lost, b.delivered
}

// lossy looks whether too much of what was on the way with last is lost
func (b *bbr) lossy(c *tcpConn, last flown, now time.Time) {
	if !muchLost(c, b.lost-last.lost, float64(last.flight)) {
		if b.most != 0 {
			b.most = max(b.most, float64(last.flight))
		}
		return
	}
	switch {
	case b.state == bbrStartup:
		b.filled = true
	case b.tried:
		b.tried = false
		if !last.limited {
			b.most = max(min(float64(last.flight), float64(b.delivered-last.delivered)), bbrBeta*min(b.fits(), float64(c.cwnd)))
		}
		if b.state == bbrUp {
			b.enter(bbrDown, now)
		}
	}
}

// slower is called when a round ends: when too much was lost in it though not more was tried, it is sent as fast as it
// has arrived
func (b *bbr) slower(c *tcpConn) {
	if b.tried || b.state == bbrRefill || b.best == 0 || !b.tooMuch(c) {
		return
	}
	if b.less == 0 {
		b.less = float64(c.cwnd)
	}
	b.less = max(float64(b.delivered-b.begun), bbrBeta*b.less)
	if b.slowed == 0 {
		b.slowed = b.rate
	}
	b.slowed = max(b.best, bbrBeta*b.slowed)
}

// enter begins a state
func (b *bbr) enter(state int, now time.Time) {
	b.state, b.phaseAt, b.phaseRound = state, now, b.round
	switch state {
	case bbrDown:
		b.up, b.ended = 0, true
		b.wait = bbrWait + time.Duration(rand.Int64N(int64(bbrWait/2)))
		b.longest = [2]time.Duration{0, b.longest[0]}
		b.lostFull, b.lostElse = b.lostFull/2, b.lostElse/2
		b.cameFull, b.cameElse = b.cameFull/2, b.cameElse/2
	case bbrRefill:
		b.slowed, b.less = 0, 0
		b.roundDelivered = b.delivered
		b.count()
	case bbrUp:
		b.tried = true
		b.full, b.flat = b.best, 0
		b.roundDelivered = b.delivered
	}
}

// next goes to the next state when it is time
func (b *bbr) next(c *tcpConn, news uint32, round, limited bool, now time.Time) {
	flight := float64(c.flight())
	switch b.state {
	case bbrStartup:
		if b.filled = b.filled || b.flat >= 3; b.filled {
			b.enter(bbrDrain, now)
		}
	case bbrDrain:
		if round && b.round > b.phaseRound+1 {
			b.tried = false
		}
		// what is on the way does not become that little when it is a queue that others keep full
		if flight <= b.fits() || b.round > b.phaseRound+3 {
			b.enter(bbrDown, now)
		}
	case bbrDown, bbrCruise:
		if round && b.ended && b.round > b.phaseRound+1 {
			// what was sent to try more is answered
			b.tried, b.ended = false, false
			if !limited && b.rates[0] != 0 {
				b.rates = [2]float64{0, b.rates[0]}
				b.rate = b.rates[1]
			}
		}
		// a connection that takes a segment less for every one that is lost has as many back after as many round trips
		rounds := min(bbrRounds, max(bbrSlowed, int(b.fits()/float64(c.mss))))
		if b.slowed != 0 {
			rounds = min(rounds, bbrSlowed)
		}
		if n := b.round - b.phaseRound; n >= bbrSlowed && now.Sub(b.phaseAt) > b.wait || n >= rounds {
			b.enter(bbrRefill, now)
		} else if b.state == bbrDown && flight <= b.fits() && (b.most == 0 || flight <= bbrRoom*b.most) {
			b.state = bbrCruise
		}
	case bbrRefill:
		if round && b.round > b.phaseRound {
			b.enter(bbrUp, now)
		}
	case bbrUp:
		if b.most != 0 && flight+float64(news)+2*float64(c.mss) > b.most {
			// that is what holds it back, and not the way
			b.flat = min(b.flat, 0)
			if round {
				b.up = max(2*b.up, float64(c.mss))
				b.most += b.up
			}
		}
		if b.flat >= 3 {
			b.enter(bbrDown, now)
		}
	case bbrProbeRTT:
		if b.phaseAt.IsZero() && flight <= b.little(c)+float64(c.mss) {
			b.phaseAt, b.phaseRound, b.roundDelivered, b.roundAt = now.Add(bbrRTTProbe), b.round, b.delivered, now
		} else if !b.phaseAt.IsZero() && news != 0 && b.round > b.phaseRound && now.After(b.phaseAt) {
			// what has arrived may have been sent again, which no round counts
			b.rttAt = now
			c.cwnd = max(c.cwnd, b.before)
			b.slowed, b.less = 0, 0
			if b.filled {
				b.enter(bbrDown, now)
				b.state = bbrCruise
			} else {
				b.enter(bbrStartup, now)
			}
		}
		return
	}
	if b.rtt != 0 && b.rate != 0 && now.Sub(b.rttAt) > bbrRTTWindow {
		b.enter(bbrProbeRTT, time.Time{})
		b.before = c.cwnd
	}
}

// little is how much is on the way while the shortest round trip is looked for
func (b *bbr) little(c *tcpConn) float64 {
	return max(b.takes()*c.srtt.Seconds()/2, bbrLeast*float64(c.mss))
}

// window sets how much can be on the way, news is how much has arrived now
func (b *bbr) window(c *tcpConn, news uint32) {
	mss, gain, queued, fits := float64(c.mss), float64(bbrCwnd), 1.0, b.fits()
	if b.state == bbrUp {
		gain, queued = bbrUpCwnd, bbrUpGain
	}
	if b.state == bbrStartup {
		if gain = bbrStartupGain; b.queueGrows() {
			gain = bbrCwnd
		}
		// the SYN can have been faster than data is, or data has waited in a queue of others from the start. So the round
		// trip of data counts, but does not take the queue as well
		fits = max(fits, bbrCwnd/gain*b.takes()*b.low.Seconds())
	}
	// when others keep a long queue on the way full, no round trip is as short as the shortest was, and what fits the way
	// is only a part of what has to be on it. That is not sent faster, so the queue does not grow by it
	target := max(gain*fits, queued*b.takes()*c.srtt.Seconds()) + 3*tcpPace.Seconds()*b.takes() + 3*mss
	cwnd := float64(c.cwnd) + float64(news)
	switch b.state {
	case bbrStartup:
		// what it started with is not too much
		cwnd = min(cwnd, max(target, bbrStart*mss))
	case bbrProbeRTT:
		cwnd = min(float64(c.cwnd), b.little(c))
	default:
		cwnd = min(cwnd, target)
	}
	if b.most != 0 && b.state != bbrStartup {
		if b.state == bbrCruise || b.state == bbrDown || b.state == bbrProbeRTT {
			cwnd = min(cwnd, bbrRoom*b.most)
		} else {
			cwnd = min(cwnd, b.most)
		}
	}
	if b.less != 0 {
		cwnd = min(cwnd, b.less)
	}
	if b.share != 0 {
		cwnd = min(cwnd, b.share*mss)
	}
	c.cwnd = uint32(min(max(cwnd, bbrLeast*mss), float64(c.window)))
}

// anew is called when all on the way counts as lost, since nothing has arrived for so long or since it is too large. How
// long that was says nothing about how fast the way is
func (b *bbr) anew(now time.Time) {
	if b.timer != nil {
		// what it was for is sent again from the start. It may run already and wait for mu
		b.timer.Stop()
		b.timer = nil
	}
	b.again, b.flying, b.head, b.before = nil, nil, 0, 0
	b.firstAt = now.Sub(tcpStarted)
	b.deliveredAt = b.firstAt
	b.repairs = true
	b.count()
}

// recovered is called for what is acknowledged when all is that was sent before something was lost. What was sent again
// and is past that may still be on its way
func (b *bbr) recovered(una uint32) {
	b.again = slices.DeleteFunc(b.again, func(s sentAgain) bool { return int32(s.end-una) <= 0 })
	if len(b.again) == 0 {
		b.stop()
	}
}

// stop ends what is still to be sent again
func (b *bbr) stop() {
	b.started()
	b.again = nil
	if b.timer != nil {
		b.timer.Stop()
	}
}

// resend sends again what is lost, and what of that has not come when an answer had the time to. It does not send all of
// that at once either, and goes on when it is time for more
func (b *bbr) resend(c *tcpConn, now time.Time) {
	mss := uint32(c.mss)
	answer := c.srtt + max(c.srtt/4, 4*c.rttvar, tcpPace)
	if c.srtt == 0 {
		answer = tcpRetransmitTicks * tcpTick
	}
	wait := time.Duration(0)
	for {
		if len(b.again) != 0 && b.answered(b.again[0]) && now.Sub(b.again[0].at) >= answer<<b.again[0].patience {
			sent := b.again[0]
			from := sent.start
			if int32(from-c.sndUna) < 0 {
				from = c.sndUna
			}
			start, end := c.hole(from)
			if start == end || int32(start-sent.end) >= 0 {
				b.again = b.again[1:]
				continue
			}
			if wait = c.pace(); wait != 0 {
				break
			}
			if int32(end-sent.end) >= 0 {
				end = sent.end
				b.again = b.again[1:]
			} else {
				b.again[0].start = end
			}
			b.patience = min(max(b.patience, sent.patience+1), bbrPatience)
			b.repeat(c, start, end, sent.times, now)
			continue
		}
		start, end := c.hole(c.resent)
		if start == end || start != c.sndUna && c.flight()+mss > c.cwnd {
			break
		}
		if int32(start-c.lost) >= 0 && !c.overtaken(start) {
			// late, for all that is known
			break
		}
		if start != c.sndUna {
			if wait = c.pace(); wait != 0 {
				break
			}
		}
		c.resent = start + min(end-start, mss)
		b.repeat(c, start, c.resent, 0, now)
	}
	if wait == 0 && len(b.again) != 0 && b.answered(b.again[0]) {
		wait = max(answer<<b.again[0].patience-now.Sub(b.again[0].at), 0)
	}
	if wait == 0 {
		return
	}
	if b.timer == nil {
		var timer *time.Timer
		timer = time.AfterFunc(wait, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if b.timer == timer && c.err == nil && c.recovering {
				b.resend(c, time.Now())
			}
		})
		b.timer = timer
	} else {
		b.timer.Reset(wait)
	}
}

// answered returns whether something has arrived since that was sent. If nothing has, the way may be gone: then it is the
// timer of the connection that tries, less and less often, and gives up
func (b *bbr) answered(s sentAgain) bool {
	return b.deliveredAt > s.at.Sub(tcpStarted)
}

// repeat sends a segment again, times is how often it was since the last anew
func (b *bbr) repeat(c *tcpConn, start, end uint32, times int, now time.Time) {
	c.retransmit(start, end)
	c.paid -= float64(end - start)
	lost := start
	if b.repairs && times == 0 && int32(c.recover-start) > 0 {
		lost = c.recover
	}
	if int32(end-lost) > 0 {
		b.lost += uint64(end - lost)
		b.lostNow(c, end)
	}
	if start == c.sndUna && times < bbrTries && c.retransmits == 0 {
		// after that, and after a timeout, the timer goes on, as it ends the connection when that one never comes
		c.stalled = 0
	}
	b.again = append(b.again, sentAgain{start, end, now, b.patience, times + 1})
}

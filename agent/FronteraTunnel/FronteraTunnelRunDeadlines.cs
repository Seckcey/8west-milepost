using System;

namespace EightWest.Agent
{
    internal readonly struct FronteraTunnelRunTime
    {
        internal readonly long Elapsed, Unix, RelayStamp;

        internal FronteraTunnelRunTime(long elapsed, long unix, long relayStamp = 0)
        {
            Elapsed = elapsed;
            Unix = unix;
            RelayStamp = relayStamp;
        }
    }

    internal sealed class FronteraTunnelRunClock
    {
        internal long Now { get; private set; } = -1;
        internal long Unix { get; private set; }
        private long _rawUnix, _relayStamp;

        internal bool Read(FronteraTunnelRunTime sample)
        {
            // Only a newly admitted launch can replace the previous session's uncertainty.
            bool fresh = sample.RelayStamp > _relayStamp;
            if (sample.Elapsed < 0 || sample.Elapsed < Now || sample.Unix <= 0 || sample.RelayStamp < _relayStamp
                || (!fresh && sample.Unix < _rawUnix)) return false;
            Unix = Now < 0 || fresh ? sample.Unix : Math.Max(sample.Unix, Add(Unix, sample.Elapsed - Now));
            _relayStamp = sample.RelayStamp;
            Now = sample.Elapsed;
            _rawUnix = sample.Unix;
            return true;
        }

        internal long Project(long unixDeadline) => unixDeadline <= Unix ? Now : Add(Now, unixDeadline - Unix);

        internal static long Add(long origin, long interval)
            => origin > long.MaxValue - interval ? long.MaxValue : origin + interval;
    }

    // A host receives these trusted native bounds independently of the web transport grant.
    // The receiving fixture must deduct elapsed time from each bound when crossing a process boundary.
    internal readonly struct FronteraTunnelRunDeadlines
    {
        internal readonly string Run;
        internal readonly long Sequence, ObservedAt, ObservedUnix, NativeUntil, PollUntil, OfferUntil, HardUntil, VisibleUntil;
        internal readonly long? JoinUntil;

        internal FronteraTunnelRunDeadlines(string run, long sequence, long observedAt, long observedUnix,
            long nativeUntil, long pollUntil, long offerUntil, long hardUntil, long visibleUntil, long? joinUntil)
        {
            Run = run;
            Sequence = sequence;
            ObservedAt = observedAt;
            ObservedUnix = observedUnix;
            NativeUntil = nativeUntil;
            PollUntil = pollUntil;
            OfferUntil = offerUntil;
            HardUntil = hardUntil;
            VisibleUntil = visibleUntil;
            JoinUntil = joinUntil;
        }

        internal long Until => Math.Min(JoinUntil ?? long.MaxValue,
            Math.Min(Math.Min(NativeUntil, PollUntil), Math.Min(OfferUntil, Math.Min(HardUntil, VisibleUntil))));
    }

    internal readonly struct FronteraTunnelRunTransportDeadlines
    {
        internal readonly FronteraTunnelRunDeadlines Bounds;
        internal readonly long GrantSequence, TransportUntil, TransportUntilUnix;

        internal FronteraTunnelRunTransportDeadlines(FronteraTunnelRunDeadlines bounds, long grantSequence,
            long transportUntil, long transportUntilUnix)
        {
            Bounds = bounds;
            GrantSequence = grantSequence;
            TransportUntil = transportUntil;
            TransportUntilUnix = transportUntilUnix;
        }

        internal long Until => Math.Min(Bounds.Until, TransportUntil);
    }

    // Synthetic BEGIN staging can start the host before the requester receives BEGUN.
    // This carries no media authority and is valid only for the exact pending BEGIN.
    internal readonly struct FronteraTunnelRunStagingDeadlines
    {
        internal readonly string Attempt, BeginNonce;
        internal readonly long BeginUntil;
        internal readonly FronteraTunnelRunDeadlines Bounds;

        internal FronteraTunnelRunStagingDeadlines(string attempt, string beginNonce, long beginUntil,
            FronteraTunnelRunDeadlines bounds)
        {
            Attempt = attempt;
            BeginNonce = beginNonce;
            BeginUntil = beginUntil;
            Bounds = bounds;
        }

        internal long Until => Math.Min(BeginUntil, Bounds.Until);
    }
}

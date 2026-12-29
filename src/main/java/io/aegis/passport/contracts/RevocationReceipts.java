package io.aegis.passport.contracts;

import java.util.List;

/** Lifecycle-facing operations. Queue leases and delivery details stay with the integration module. */
public interface RevocationReceipts {
    interface Pending {
        String taskId();
        String app();
        Long waitUntilMs();
    }

    List<String> downstreamApps();
    boolean hasDeparture(Long uid);
    boolean hasUnfinished(Long uid);
    List<? extends Pending> outstanding(Long uid);
    String lastChange(Long uid);
    String begin(Long uid,Long actor,long revision,String action);
    void confirmed(String event,String app,String note);
    void schedule(String event,String app,Long deadline);
    void manual(String event,String app,String note);
    void supersede(Pending job,long revision);
}

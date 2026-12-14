package chek.vpn;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

enum Verdict {
    IDLE, IGNORED, ALLOWED, WARN, BLOCK
}

record Assessment(PersonalVpn vpn, String country, Verdict verdict, String detail) {
    String key() {
        return verdict + "|" + vpn.name() + "|" + vpn.serverIp() + "|" + country;
    }
}

final class Policy {
    private Policy() {
    }

    /** Кто включился раньше, не важно: смотрим только текущую пару. */
    static List<Assessment> assess(Picture picture, CountryLookup countries, Config config) {
        boolean workOn = !picture.work().isEmpty();
        Set<String> workIps = new LinkedHashSet<>();
        for (WorkVpn work : picture.work()) {
            if (work.serverIp() != null) {
                workIps.add(work.serverIp());
            }
        }
        List<Assessment> result = new ArrayList<>();
        for (PersonalVpn vpn : picture.personal()) {
            if (vpn.serverIp() != null && workIps.contains(vpn.serverIp())) {
                continue;
            }
            String country = vpn.serverIp() == null ? null : countries.country(vpn.serverIp());
            if (Config.ignored(config, vpn.name())) {
                result.add(new Assessment(vpn, country, Verdict.IGNORED, null));
                continue;
            }
            if (!workOn) {
                result.add(new Assessment(vpn, country, Verdict.IDLE, null));
                continue;
            }
            if (country == null) {
                String text = "Рабочий OpenVPN включён. Вижу личный VPN «" + vpn.name()
                        + "», но страна сервера не определена. Я его не трогаю.";
                result.add(new Assessment(vpn, null, Verdict.WARN, text));
                continue;
            }
            if (config.allowCountries.contains(country)) {
                result.add(new Assessment(vpn, country, Verdict.ALLOWED, null));
                continue;
            }
            String where = vpn.serverIp() == null ? "" : " (" + vpn.serverIp() + ")";
            String text = "Рабочий OpenVPN включён. Личный VPN «" + vpn.name() + "»" + where
                    + " — сервер в " + Names.phrase(country) + ", не в России.";
            result.add(new Assessment(vpn, country, Verdict.BLOCK, text));
        }
        return result;
    }
}

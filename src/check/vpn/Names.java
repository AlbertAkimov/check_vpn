package check.vpn;

import java.util.HashMap;
import java.util.Map;

final class Names {
    private static final Map<String, String> COUNTRY = new HashMap<>();

    static {
        put("RU Россия", "UA Украина", "BY Беларусь", "KZ Казахстан", "AM Армения", "GE Грузия",
                "AZ Азербайджан", "UZ Узбекистан", "KG Киргизия", "TJ Таджикистан", "TM Туркменистан",
                "MD Молдова", "LV Латвия", "LT Литва", "EE Эстония", "FI Финляндия", "SE Швеция",
                "NO Норвегия", "DK Дания", "DE Германия", "NL Нидерланды", "BE Бельгия", "LU Люксембург",
                "FR Франция", "CH Швейцария", "AT Австрия", "PL Польша", "CZ Чехия", "SK Словакия",
                "HU Венгрия", "RO Румыния", "BG Болгария", "GR Греция", "IT Италия", "ES Испания",
                "PT Португалия", "IE Ирландия", "GB Великобритания", "IS Исландия", "TR Турция",
                "IL Израиль", "AE ОАЭ", "SA Саудовская Аравия", "US США", "CA Канада", "MX Мексика",
                "BR Бразилия", "AR Аргентина", "AU Австралия", "NZ Новая Зеландия", "JP Япония",
                "KR Корея", "CN Китай", "HK Гонконг", "TW Тайвань", "SG Сингапур", "IN Индия",
                "TH Таиланд", "VN Вьетнам", "ID Индонезия", "MY Малайзия", "PH Филиппины",
                "ZA ЮАР", "EG Египет", "RS Сербия", "HR Хорватия", "SI Словения", "CY Кипр",
                "MT Мальта", "AL Албания", "ME Черногория", "BA Босния и Герцеговина", "MK Северная Македония");
    }

    private Names() {
    }

    private static void put(String... pairs) {
        for (String pair : pairs) {
            int space = pair.indexOf(' ');
            COUNTRY.put(pair.substring(0, space), pair.substring(space + 1));
        }
    }

    static String phrase(String code) {
        if (code == null || code.isBlank()) {
            return "неизвестной стране";
        }
        String name = COUNTRY.get(code);
        if (name == null) {
            return "стране с кодом " + code;
        }
        return "стране «" + name + "» (" + code + ")";
    }
}

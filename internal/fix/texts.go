package fix

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Texts is what the administrator reads, in French or in English. The texts
// belong to the agent: the platform cannot change what is shown before the "yes".
type Texts struct {
	fr bool
}

// TextsFor gives the texts of a language: "fr", else English.
func TextsFor(lang string) Texts { return Texts{fr: lang == "fr"} }

func (t Texts) pick(p [2]string) string {
	if t.fr {
		return p[0]
	}
	return p[1]
}

// titles: what each correction does, in French then in English. %d is the
// number found on this server.
var titles = map[string][2]string{
	"ssh.password_login":        {"SSH : refuser les mots de passe, garder les clés", "SSH: refuse passwords, keep keys"},
	"ssh.root_login":            {"SSH : root seulement avec une clé", "SSH: root with a key only"},
	"ssh.weak_algorithms":       {"SSH : retirer %d algorithme(s) faible(s)", "SSH: remove %d weak algorithm(s)"},
	"kernel.network":            {"Système : %d protection(s) réseau", "System: %d network protection(s)"},
	"kernel.memory":             {"Système : %d protection(s) mémoire", "System: %d memory protection(s)"},
	"logs.auditd":               {"Installer et démarrer auditd", "Install and start auditd"},
	"logs.persistent":           {"Garder les journaux du système sur le disque", "Keep the system logs on the disk"},
	"system.time_sync":          {"Mettre l'horloge à l'heure automatiquement", "Keep the clock on time automatically"},
	"security.fail2ban":         {"Fail2Ban : bloquer les essais de mots de passe", "Fail2Ban: block password guessing"},
	"security.cron_orphans":     {"Mettre de côté %d tâche(s) d'un compte supprimé", "Put aside %d task(s) of a deleted account"},
	"resources.nginx_workers":   {"nginx : utiliser tous les processeurs", "nginx: use every processor"},
	"web.version_disclosure":    {"Serveur web : masquer la version", "Web server: hide the version"},
	"panel.autoupdates":         {"Plesk : mises à jour automatiques", "Plesk: automatic updates"},
	"mail.greylisting":          {"E-mail : liste grise (premier message retardé de quelques minutes)", "Mail: greylisting (first message delayed by a few minutes)"},
	"mail.spf":                  {"E-mail : contrôle SPF, sans rien refuser", "Mail: SPF check, nothing refused"},
	"mail.dkim":                 {"E-mail : autoriser la signature DKIM", "Mail: allow DKIM signing"},
	"mail.dmarc":                {"E-mail : contrôle DMARC des messages reçus", "Mail: DMARC check of received messages"},
	"mail.spamassassin":         {"E-mail : filtre antispam SpamAssassin", "Mail: SpamAssassin filter"},
	"mail.outgoing_limits":      {"E-mail : 20 messages par heure et par boîte", "Mail: 20 messages an hour for each mailbox"},
	"mail.cleartext_auth":       {"E-mail : refuser les mots de passe non chiffrés", "Mail: refuse unencrypted passwords"},
	"mail.weak_auth_mechanisms": {"E-mail : retirer %d méthode(s) de connexion ancienne(s)", "Mail: remove %d old login method(s)"},
	"mail.log_coverage":         {"E-mail : garder le journal plus longtemps", "Mail: keep the log longer"},
	"db.slow_log":               {"Base de données : journal des requêtes lentes", "Database: slow query log"},
	"db.flush_log_durability":   {"Base de données : écriture sûre sur le disque", "Database: safe writing to the disk"},
	"resources.db_tmp_disk":     {"Base de données : 64 Mo pour les tables temporaires", "Database: 64 MB for temporary tables"},
	"system.security_updates":   {"Installer %d mise(s) à jour de sécurité", "Install %d security update(s)"},
	"packages.exploited":        {"Failles déjà exploitées : %d mise(s) à jour de sécurité", "Exploited flaws: %d security update(s)"},
	Reboot:                      {"Redémarrer le serveur, en dernier", "Restart the server, last"},
}

// reasons: why a correction was left or undone.
var reasons = map[string][2]string{
	"change_failed":         {"une étape a échoué", "a step failed"},
	"stopped":               {"arrêté avant cette correction", "stopped before this correction"},
	"check_failed":          {"le contrôle après le changement a échoué", "the check after the change failed"},
	"service_failed":        {"un service est tombé en panne après le changement", "a service failed after the change"},
	"config_refused":        {"le programme a refusé le nouveau réglage", "the program refused the new setting"},
	"no_journal":            {"impossible de noter le retour en arrière", "the way back could not be recorded"},
	"ssh_unreadable":        {"réglages SSH illisibles", "SSH settings not readable"},
	"ssh_own_rules":         {"SSH a déjà des règles particulières (Match)", "SSH already has rules of its own (Match)"},
	"no_key_login":          {"aucune connexion par clé vue en 30 jours : risque de perdre l'accès", "no connection with a key seen in 30 days: access could be lost"},
	"ssh_silent":            {"SSH ne répondait plus", "SSH no longer answered"},
	"crypto_policy_unknown": {"politique de chiffrement du système illisible", "crypto policy of the system not readable"},
	"crypto_policy_fips":    {"politique de chiffrement FIPS, à garder", "FIPS crypto policy, to be kept"},
	"kernel_unreadable":     {"réglages du noyau illisibles", "kernel settings not readable"},
	"container":             {"impossible dans un conteneur", "not possible in a container"},
	"system_unknown":        {"système non pris en charge", "system not supported"},
	"install_failed":        {"l'installation des paquets a échoué", "the installation of the packages failed"},
	"lists_unreachable":     {"listes de paquets inaccessibles", "package lists not reachable"},
	"journal_unreadable":    {"réglages des journaux illisibles", "log settings not readable"},
	"journal_choice":        {"quelqu'un a choisi de ne pas garder ces journaux", "somebody chose not to keep these logs"},
	"ntp_missing":           {"aucun programme de mise à l'heure installé", "no time program installed"},
	"ntp_silent":            {"aucun serveur de temps ne répond", "no time server answers"},
	"needs_plesk":           {"réglage à faire à la main sans Plesk", "to be set by hand without Plesk"},
	"fail2ban_missing":      {"Fail2Ban n'est pas installé dans Plesk", "Fail2Ban is not installed in Plesk"},
	"accounts_unknown":      {"liste des comptes illisible", "accounts not readable"},
	"no_nginx":              {"nginx n'est pas installé", "nginx is not installed"},
	"nginx_other_place":     {"réglage écrit ailleurs dans nginx", "set somewhere else in nginx"},
	"nginx_already_broken":  {"nginx refuse déjà sa configuration actuelle", "nginx already refuses its current settings"},
	"plesk_unreadable":      {"Plesk n'a pas répondu", "Plesk did not answer"},
	"plesk_refused":         {"Plesk a refusé le réglage", "Plesk refused the setting"},
	"spamassassin_missing":  {"SpamAssassin n'est pas installé dans Plesk", "SpamAssassin is not installed in Plesk"},
	"rotation_own_rules":    {"règles de conservation modifiées à la main", "log rules changed by hand"},
	"disk_low":              {"pas assez de place sur le disque", "not enough room on the disk"},
	"memory_low":            {"pas assez de mémoire", "not enough memory"},
	"database_unreadable":   {"base de données inaccessible", "database not reachable"},
	"database_refused":      {"la base a refusé le réglage", "the database refused the setting"},
	"database_file_unread":  {"la base ne lirait pas ce fichier au redémarrage", "the database would not read this file at its next start"},
	"tmp_already_large":     {"déjà 64 Mo ou plus : les requêtes sont à revoir", "already 64 MB or more: the queries are to be reviewed"},
	"packages_unreadable":   {"liste des mises à jour illisible", "updates not readable"},
	"packages_broken":       {"une ancienne installation est restée inachevée", "an earlier installation was left unfinished"},
	"updates_left":          {"des mises à jour restent à installer", "some updates are left"},
	"reboot_not_needed":     {"aucun redémarrage n'est demandé", "no restart is needed"},
	"reboot_refused":        {"le redémarrage n'a pas pu être programmé", "the restart could not be planned"},
	"reboot_stopped":        {"une mise à jour a échoué : à regarder avant de redémarrer", "an update failed: to be looked at before a restart"},
	"unknown_fix":           {"correction inconnue de cet agent", "correction unknown to this agent"},
}

// Title is the line of a correction.
func (t Texts) Title(id string, n int) string {
	s := t.pick(titles[id])
	if strings.Contains(s, "%d") {
		return fmt.Sprintf(s, n)
	}
	return s
}

// Reason explains a reason of the closed list.
func (t Texts) Reason(code string) string {
	if r, ok := reasons[code]; ok {
		return t.pick(r)
	}
	return t.pick(reasons["change_failed"])
}

// Say picks a sentence: French, then English.
func (t Texts) Say(fr, en string) string { return t.pick([2]string{fr, en}) }

// shorts are the titles that hold a number, without it.
var shorts = map[string][2]string{
	"ssh.weak_algorithms":       {"SSH : algorithmes faibles", "SSH: weak algorithms"},
	"kernel.network":            {"Système : protections réseau", "System: network protections"},
	"kernel.memory":             {"Système : protections mémoire", "System: memory protections"},
	"security.cron_orphans":     {"Tâches d'un compte supprimé", "Tasks of a deleted account"},
	"mail.greylisting":          {"E-mail : liste grise", "Mail: greylisting"},
	"mail.weak_auth_mechanisms": {"E-mail : méthodes de connexion anciennes", "Mail: old login methods"},
	"system.security_updates":   {"Mises à jour de sécurité", "Security updates"},
	"packages.exploited":        {"Failles déjà exploitées", "Exploited flaws"},
}

// Short is the title of a result line.
func (t Texts) Short(id string) string {
	if s, ok := shorts[id]; ok {
		return t.pick(s)
	}
	return t.pick(titles[id])
}

func (t Texts) state(r Result) string {
	switch r.State {
	case Done:
		return t.Say("fait et contrôlé", "done and checked")
	case Already:
		return t.Say("déjà en place", "already in place")
	case Reverted:
		return t.Say("annulé : ", "undone: ") + t.Reason(r.Reason)
	case Failed:
		return t.Say("ÉCHEC, à regarder : ", "FAILED, to be looked at: ") + t.Reason(r.Reason)
	default:
		return t.Reason(r.Reason)
	}
}

func dots(s string, width int) string {
	if n := width - utf8.RuneCountInString(s); n > 0 {
		return s + " " + strings.Repeat(".", n)
	}
	return s + " ..."
}

func (t Texts) line(n int, id string, r Result) string {
	return fmt.Sprintf("  %2d  %s %s", n, dots(t.Short(id), 52), t.state(r))
}

func (t Texts) undone(id string) string {
	return "  " + dots(t.Short(id), 56) + " " + t.Say("remis comme avant", "put back")
}

func (t Texts) undoFailed(id string, modified bool) string {
	why := t.Say("non remis, voir hostaudit.log", "not put back, see hostaudit.log")
	if modified {
		why = t.Say("non remis : un fichier a été modifié depuis", "not put back: a file was modified since")
	}
	return "  " + dots(t.Short(id), 56) + " " + why
}

// Show prints what would be done and returns how many corrections are ready.
func (t Texts) Show(items []Item, unknown []string) (text string, count int) {
	var b strings.Builder
	section := func(title string, want func(Item) bool) {
		first := true
		for _, it := range items {
			if !want(it) {
				continue
			}
			if first {
				fmt.Fprintf(&b, "\n%s\n", title)
				first = false
			}
			if it.Plan.State == Ready {
				count++
				fmt.Fprintf(&b, "  %2d  %s\n", count, t.Title(it.ID, it.Plan.N))
				if it.ID == "system.security_updates" || it.ID == "packages.exploited" && it.With == "" {
					fmt.Fprintf(&b, "      %s\n", t.Say("Pas de retour automatique : avez-vous un instantané du serveur ?", "No automatic way back: do you have a snapshot of the server?"))
				}
				continue
			}
			fmt.Fprintf(&b, "   -  %s\n", t.Short(it.ID))
			if it.Plan.State == Blocked {
				fmt.Fprintf(&b, "      %s\n", t.Reason(it.Plan.Reason))
			}
		}
	}
	ready := func(cut bool) func(Item) bool {
		return func(it Item) bool { return it.Plan.State == Ready && (it.Group != Quiet) == cut }
	}
	section(t.Say("Sans coupure", "Without a cut"), ready(false))
	section(t.Say("Avec coupure", "With a cut"), ready(true))
	section(t.Say("Déjà en place", "Already in place"), func(it Item) bool { return it.Plan.State == Already })
	section(t.Say("Laissé à la main", "Left to be done by hand"), func(it Item) bool { return it.Plan.State == Blocked })
	if len(unknown) > 0 {
		fmt.Fprintf(&b, "\n%s\n", t.Say(fmt.Sprintf("%d correction(s) inconnue(s) de cet agent : ignorée(s).", len(unknown)), fmt.Sprintf("%d correction(s) unknown to this agent: ignored.", len(unknown))))
	}
	return b.String(), count
}

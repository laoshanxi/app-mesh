#pragma once

#include <string>

std::string generatePassword(int length, bool lowerLettersEnabled, bool upperLettersEnabled, bool numbersEnabled,
							 bool specialsEnabled);

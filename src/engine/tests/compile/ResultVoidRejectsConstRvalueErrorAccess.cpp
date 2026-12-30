// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "../../Result.h"

#include <utility>

void ReadErrorFromConstRvalue()
{
    const Kompli::Result<void> result(Kompli::Error(1));
    (void)std::move(result).Error();
}
